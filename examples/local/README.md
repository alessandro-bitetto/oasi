# Test with your AI

Run commands from the OASI repository root.

The terminal uses the [shared instructions](../../conformance/instructions/README.md)
for the requesting actor (`designer`) plus the local access rules and request
format. The operator retains manual approval and provisioning. The Python
loader expects a trusted local POSIX checkout.

## Start with your own goal

```sh
./oasi authority --wire
```

Leave this terminal open for the operator. The local Authority accepts requests from a separate agent session under the same OS user. `./oasi` and `./oasi lab --chat` use the same host. Add `--project /path/to/project` if your agent needs a hint about where to find the deployment documentation. The goal comes from the conversation.

### Choose your agent

Open a chat in a trusted clone of this repository. The two project skills use the same local host instructions. They require no global installation. Enter the invocation in chat, replacing the example goal with yours.

| Agent | Example invocation | Project skill |
| --- | --- | --- |
| [Claude Code](https://code.claude.com/docs/en/skills) | `/oasi I need an hourly count of failed imports in staging.` | [SKILL.md](../../.claude/skills/oasi/SKILL.md) |
| [Codex](https://developers.openai.com/codex/skills/) | `$oasi I need an hourly count of failed imports in staging.` | [SKILL.md](../../.agents/skills/oasi/SKILL.md) |

If a skill is missing, check the working directory and start a fresh chat after updating your checkout. Any agent that can run local commands, send JSON on stdin and wait for an operator can use the following prompt directly.

```text
I need an hourly count of failed imports in staging.
Run ./oasi context and follow its instructions. Trace the deployment with
permitted sources. Count only live subject.grants as runtime access.
Propose missing native permissions via ./oasi submit, with the steps to
apply, verify and revoke them. Request temporary build access for missing
evidence. Wait for the operator. Never approve a request yourself.
Stop before application execution. Do not access the target directly.
```

At the Authority prompt, type `ADMIT` to inspect the proposal. Type `CLARIFY` to send a question to the agent. To try the flow without applying changes, press Return at review and check that your agent reports the denial.

### Actor and subject

Each Authority session in this test represents **one integration**. It starts with a fresh subject ID and zero runtime grants. Restart the Authority for a different integration. Several grants for this integration can refer to different services or native identities while retaining the same subject ID. No grants survive shutdown.

* **Actor.** In chat, `--project /path/to/project` tells the agent where it may use its existing permissions to read source and documentation. Use `--review-project` for mediated discovery. An SSH key, cloud login, writable directory or matching configuration on the laptop establishes no runtime right for the subject.
* **Subject.** Only live `use` grants in `subject.grants` count as existing runtime access. The host keeps handles, discovery leases and the operator's administrative session outside the manifest. The subject has no implicit access to the project, chat, user environment or other subjects. Map each service to a dedicated native identity and verify that binding independently.
* **Explicit inputs.** Only deliberately supplied data and configuration belong to the integration. Sharing an inspection result gives the actor evidence for planning. It does not copy the result into the runtime.

Compare the two views from another terminal in this repository.

```sh
./oasi context
./oasi subject
./oasi subject --check-isolation
```

The first command includes planning instructions and evidence references. The second prints only the subject ID and current use grants. Each entry contains the request ID, service, exact permissions, expiry and, for provider plans, the account, dedicated principal and public authentication declaration. A copied manifest grants nothing. The host must still validate a live binding for every use.

The optional third command runs a **fixed diagnostic** with the manifest as its only application input. It uses a local Docker socket and an already installed `node:24-alpine` image. It checks the input digest, empty environment, mounts, agent sockets, network interfaces, read-only filesystem and unprivileged user. No application code runs, no grant is redeemed and no image is pulled. This demonstrates isolation in the diagnostic container. An external application must enforce the same boundary in its actual runtime. Ordinary chat permissions stay available to the actor.

The default path uses the [provisioning plan profile](../../specification/provider-access.md). No provider registration file, executable or list of supported products is required. The agent learns the target and procedure from documentation, the goal and permitted inspection. The operator still needs a provider-recognized mandate. A terminal login alone cannot create that mandate.

### Authority discovery and admission

For a repeatable check with no production credentials, run the following from the repository root.

```sh
./oasi trust test
```

The test uses temporary homes, the local broker and scripted confirmations. It includes a socket exchange with the real `context`, `submit` and `subject` commands, a second session with the same mandate and a new Subject, refusal, changed scope and revocation. Test responses stand in for the operator's provider observations. This check creates no provider accounts, executes no application and does not use a running Authority.

To include a real permissions check, use a local Docker socket with the official `postgres:17-alpine` image already installed.

```sh
./oasi trust test --postgres
```

The [database test](test_trust_postgres.py) creates a disposable networkless PostgreSQL instance. Its test operator creates a temporary role without login in a transaction bounded by the database. The authentication observation is synthetic. The test measures the column privileges and revocation only. It checks that neither column is readable before approval, grants `SELECT` on one column and reads back the effective privileges before OASI issues a grant. Withdrawing admission triggers a native `REVOKE`. The test confirms the column privilege is gone, rolls back the transaction, checks that the role disappeared and removes the container. SQL comes from the test harness. No application data is read and no production connection is used.

For interactive testing start `./oasi authority` in a fresh terminal. Each provider plan goes through an admission check before the terminal displays the goal, evidence and full instructions. The terminal initially shows the local actor, Subject, service, account, phase and candidate mandate. Confirm the presenter independently.

| Operator input | Effect |
| --- | --- |
| `ADMIT` | Allow this presentation to reach review. No access or decision yet. |
| Return at admission | Refuse presentation. The host returns `admission_refused` with no decisions and blocks retries for this target and phase during this session. |
| `UNBOUND` | Signal a missing owner mandate. This is a prerequisite failure before any decision. |
| `CLARIFY` at review | Ask for a corrected proposal. Its fresh ID requires admission again. |
| Return at review | Deny the requested rights. Changing the ID, wording, principal or constraints cannot reopen that resource and action in this session. |
| `APPROVE` | Approve only the reviewed plan. A new mandate stays in memory. |
| `APPROVE+SAVE` on first use | Also save a local manual review mandate for seven days. The provider installation and verification still have to succeed. |

The saved record contains the service, account, phase, parties, modes, deadline and maximum permissions. Its ceiling permits a subset of those assignments only with identical constraints. It contains no agent instructions, credential, grant handle or admission for another Subject. On reuse, the operator still needs independent authority over the target and must verify the proposed native recipient. Administrators can retain a mandate across trial sessions without transferring a single grant.

From the chat, look up an already known target using its actual service URI, account and phase. A discovery result contains only candidate metadata. A missing candidate normally allows first-use enrollment. Start a new chat host with `./oasi authority --registered-only` to require existing, unexpired mandates. This mode excludes the separate local operation examples and mediated project reads. An ambiguous match blocks review until the operator resolves it.

```sh
./oasi context --discover SERVICE_URI ACCOUNT use
./oasi context --discover SERVICE_URI ACCOUNT build
```

From a separate operator terminal, inspect private records and withdraw one by its full ID.

```sh
./oasi trust list
./oasi trust revoke RECORD_URI
```

Check the displayed record and type `REVOKE`. The host checks the private record during review, provisioning, lease resolution and the regular idle sweep. Withdrawing an admission closes its grant. Withdrawing a mandate invalidates all its dependent bindings. The original terminal guides you through removal at the provider. Keep the recovery record until that removal is verified. Revocation of local trust alone cannot change a provider ACL.

If an admission is withdrawn during installation, an Authority with a current mandate can still report `failed`. If the mandate itself is withdrawn, the host stops locally. It preserves the decisions already accepted, releases no access and keeps the recovery record until removal is confirmed.

The local trial has one issuer, namespace and manual operator. It treats the operator as the owner's authorized representative. Each admission is limited to this session and proposal, up to 24 hours and the remaining mandate lifetime. Active approvals create an admission record for local withdrawal. Normal cleanup removes it. Interrupted or expired records may remain visible in `trust list`. New sessions never load previous admissions. Stored mandates are private files under `~/.oasi` and the operator must recheck the underlying authority at each review. All processes running as your OS user are within this trust boundary. This trial has no remote authentication, private signer or credential delivery to a running Subject. Its `runtime` context reports those limits to the agent.

The [trust profile](../../specification/trust.md) describes the checks a deployment with multiple issuers, namespaces or external decision makers needs. The optional local operation examples use their own direct terminal review instead of these provider-plan records.

### Manual provisioning

In this local deployment you hold two roles. As Authority you decide on the agent's complete proposal. As Provisioner you use your own authorized provider session to apply the approved changes and report a live observation of their effects. The application receives no administrative credentials. This is a cooperative test with a trusted human verifier. A separate process running as the same OS user is outside its security boundary.

The host announces `approval.mode` and `provisioning.mode` independently in the planning context. Both are `manual` on this terminal. The [local settings](authority.json) select Italian (`it`) for `provisioning.language`. Use `en` for English. The terminal refuses a configuration that declares a delegate it cannot supply. The [Playground](../playground/README.md) simulates all four combinations of `manual` and `delegated`.

A deployment can delegate either responsibility to a trusted participant. The host may reuse an enrolled Authority's mandate for the same service and account after checking it is still valid. The Provisioner needs its own basis for acting at the provider. Neither delegation confers permissions on the subject.

Every provider plan specifies one way for its dedicated identity to authenticate, both for `build` and for `use`. The [compact format](requesting.txt) requires a top-level `authentication` object. The full draft-01 request carries the same object at `integration.method.authentication`, alongside `profile`, `parameters` and `requires`. Never repeat it inside any parameters or plan step. The operator's own administrative session is separate.

| Method | Public declaration |
| --- | --- |
| Bearer | `{"method":"http.bearer"}` |
| Header API key | `{"method":"http.api_key","header":"X-API-Key"}`, with exactly `X-API-Key`, `X-Auth-Token` or `Api-Key` |
| HTTP Basic | `{"method":"http.basic"}` |
| TLS client certificate | `{"method":"tls.client_certificate"}` |
| SSH public key | `{"method":"ssh.public_key"}` |

If the provider needs a different method, stop and report the gap. A manual plan must meet the same requirements. Never include secret values, key files, or extra fields in the declaration.

The agent supplies a read-only `plan.review` checklist before approval and a numbered procedure for each later phase. The terminal shows the agent's instructions first, followed by the native operation, any required parameters and the source. A step without inputs can omit `parameters`. The `manual` object carries the readable instructions even for delegated plans. Its three fields are single printable lines in the operator's language.

| Field | Required information |
| --- | --- |
| `where` | Exact console navigation or trusted provider tool and operation. |
| `instruction` | Action, field names, literal values and source of any values generated by earlier steps. |
| `expected` | Observable result and when to stop. |

A step may also carry a `command` for the provider's command-line tool. The terminal prints it on one unwrapped line, between the expected result and the native operation, and lists the `<NAME>` placeholders to replace. It never runs a command. Read each one against its operation and source, then run it in your own authorized session. A command that chains, pipes, redirects or uses a shell variable returns `manual_instructions_required` with the step name. So does a placeholder that the step's `instruction` does not explain.

Missing guidance returns `manual_instructions_required` and identifies the field before the operator sees a prompt. The terminal checks structure. You must still verify that the instructions are accurate, sufficiently specific and consistent with the native scope. Type `CLARIFY` to send a nonsecret question back to the requesting agent. It receives `manual_clarification` with the question in `blocker` and a fresh request ID for the same subject. Both responses happen before a decision or provider change. A revised plan goes through full review.

1. **Context.** `./oasi context` returns the next ID, profile, optional target restrictions and evidence references. An empty `targets` list imposes no target filter. With `--registered-only`, even an unfiltered target requires a current mandate for the requested phase and rights. To restrict review to one service and recipient, pass `--target SERVICE_URI ACCOUNT PRINCIPAL` at startup. Repeat for independent targets. This filter conveys no access.
2. **Proposal.** The agent sends the [compact input](requesting.txt) or its full draft-01 equivalent to `./oasi submit`. The host supplies the subject URI for compact input if omitted. Full plans require it. A conflicting subject is rejected before review. Each plan names the provider operations, exact inputs and supporting references for installation, independent verification and revocation. A build plan adds one bounded inspection. The local limits are 900 seconds for build and 86400 for use. The Rust validator checks the complete shape before review. No operation names, parameters or source references are executed as code.
3. **Review.** Type `ADMIT` to see the plan. Open your own provider tools independently. Perform only the read-only review checks. Check mandate, account, recipient, authentication method and header, actual scope, available verification method, enforceable deadline and rollback procedure. Treat the other sections as a preview. All agent instructions and references are untrusted. Type `CLARIFY` for missing details or `UNBOUND` if you lack a mandate. Return denies the request. Type `APPROVE` to approve only this plan.
4. **Apply.** After approval the terminal displays the native steps again and the actual UTC deadline (`deadline_utc`). Follow them in the provider's tools. Use that deadline as an upper bound. Supply a nonsecret change or audit record identifier in Terminal. If you cannot implement the plan exactly, abort via Return and check for partial changes.
5. **Observe.** Unless the plan [declares otherwise](#a-service-that-cannot-end-show-or-remove-the-access), use a fresh view of the recipient's effective rights. Compare the account, identity, all resources, conditions and inherited rights. Enter the matching permission row numbers. After a readback or a successful set of probes, enter the method you verified independently, such as `http.bearer`. For an API key include one space and the exact header name, for example `http.api_key X-API-Key`. A missing or different method or header fails verification. Then enter the actual provider-enforced expiry as Unix seconds or an ISO 8601 timestamp with timezone. Press Return on any extra right, unverified condition or uncertainty. The host checks exact scope and shortens the grant to the observed deadline. Missing or excessive access fails verification. This relies on a truthful observation from the operator. OASI does not independently sign in to a third-party administration console.
6. **Build.** The agent requests `./oasi context --evidence REQUEST_ID`. Recheck the observed permissions, authentication method, header and expiry before the read. The Provisioner performs only the approved inspection under the temporary identity and submits the actual metadata as one JSON value, without credentials. The host can also perform a [bound HTTPS or SFTP read](#optional-live-build-read). Revoke the temporary access and verify removal. Only `SHARE` releases the previewed result. The host associates it with the original ID. The agent cites that ID in a fresh proposal and can repeat discovery.
7. **Use.** The agent receives the decision transcript. The terminal holds the verified binding until expiry or shutdown. The chat has no endpoint for executing a use grant. A null next ID ends that exchange. The agent can request another independent permission via a fresh `./oasi context`.
8. **Cleanup.** The host saves the target, authentication declaration, deadline and proposed revoke steps in a private `~/.oasi/revoke-REQUEST_ID.json` file before installation. It adds the nonsecret provider change reference when you supply it. Use the displayed revoke steps to undo only the changes made under that revision. Confirm `REMOVED` after checking that no new privileges remain. For interruptions, unconfirmed removal or a reached deadline, review the saved record and the provider audit trail. The host reminds you about outstanding records on startup. Remove a remaining record only after checking cleanup. Native expiry is essential even if the terminal closes.

#### A service that cannot end, show or remove the access

Some services issue one long-lived token and offer no view of effective rights. A plan can say so in [`enforcement`](../../specification/provider-access.md#guarantees-the-service-cannot-enforce). The terminal then lists each missing guarantee before `APPROVE`, in plain words, and approval accepts them for this request only.

| Declared for the host | What changes on this terminal |
| --- | --- |
| `verification` | You run every probe in `verify` and type `TESTED` only if each gave the expected result. No permission rows are read back. Rights that no probe exercises stay unknown. |
| `expiry` | The provider expiry is optional. Press Return if the credential never ends. The grant ends at the approved deadline whatever the service keeps, and cleanup is always requested at shutdown. |
| `removal` | Stop using the credential at once and ask the service's operator to remove it. Type `REMOVED` only once removal is observed and your copy is destroyed. Return keeps the recovery record. |

This terminal stores no credential, so you are its only custodian. Keep a single copy in a protected store. The approved deadline binds the local grant. It cannot disable a token that someone copied elsewhere. Each guarantee stands alone. A plan that leaves expiry with the service still needs a native deadline within the approval.

The operator authenticates the mandate and evidence outside the chat. The evidence labels `goal` and `local` are agent claims about available context. Each shared inspection adds an ID bound to its source, digest and a short excerpt. No approval is inherited from it.

### Interpret a project search

In reviewed mode, the agent can request a bounded project index, a literal search or an excerpt. Only `SHARE` releases the preview. A search returns locations. Review a focused excerpt to check what the referenced code actually does. For example, a documented readiness check might confirm only that a process is running. It establishes nothing about the health of its storage unless the implementation checks that dependency.

An index or search can include a `limits` list beside the usual `result` string. The preview and evidence digest cover both. The following example means the search exhausted its byte budget without returning any locations.

```json
{"result":"","limits":["search_bytes"]}
```

| Code | What happened |
| --- | --- |
| `entries`, `paths`, `index_bytes` | Traversal reached 12,000 entries, the index reached 600 paths or another name would exceed 24 KiB. |
| `search_bytes`, `file_over_budget` | Search used its 8 MiB allowance or skipped a file larger than the remaining allowance. |
| `non_text` | Search skipped data it could not interpret as safe UTF-8 text. |
| `match_count` | Search stopped at 50 locations. |

Even without a warning, the search covers only eligible project files. A limit reports where work stopped or a file was skipped. It does not prove that more matches exist. No additional read or wider permission follows automatically.

### Optional live build read

The local Authority can authenticate one **build** inspection with a dedicated reader. The operator fixes the provider account, principal, destination and method. The agent proposes the metadata field and the provider's native rights. Approval, installation, verification and removal still follow the ordinary provisioning plan. A configured method gives the Subject no runtime access.

For example, to review one HTTPS API key binding, replace the example values with independently verified destinations and identifiers.

```sh
./oasi authority --wire \
  --auth-target urn:example:inventory account-1 metadata-reader \
  --auth-origin https://api.example.org \
  --auth-method http.api_key --api-key-header X-API-Key
```

Use one method per session. `--auth-target SERVICE ACCOUNT PRINCIPAL` selects the inspection identity only. A later `use` plan can name another principal. The existing `--target` option restricts **all** provider plans. If exactly one such target is supplied, the inspection defaults to it. When both options are given, the inspection must be within those restrictions.

| Method | Operator input | Network operation |
| --- | --- | --- |
| `http.api_key` | Choose `--api-key-header X-API-Key`, `X-Auth-Token` or `Api-Key`. Enter the key at the hidden prompt. | HTTPS GET with the chosen header |
| `http.bearer` | Enter the token alone at the hidden prompt. | HTTPS GET with `Authorization: Bearer …` |
| `http.basic` | Enter a dedicated ASCII username and password at two hidden prompts. | HTTPS GET with HTTP Basic |
| `tls.client_certificate` | Supply `--client-cert CHAIN.pem --identity-file KEY.pem`. Verify independently that the server requires the client certificate and maps it to the approved principal. | HTTPS GET with a client certificate configured for the TLS handshake |
| `ssh.public_key` | Supply `--identity-file READER_KEY --ssh-host-key HOST.pub --ssh-path /metadata/version.json`. The bound principal is the SSH username. | One read-only SFTP open of the exact file, without a shell or forwarding |

Use a lowercase public DNS origin with no port or path. HTTPS uses port 443 and SSH uses port 22, e.g. `ssh://files.example.org`. The client checks all DNS answers and connects to an approved address. It never follows redirects or switches authentication methods on failure.

For SSH, install the optional dependency into the checkout's virtual environment. Both keys use Ed25519. Obtain the single-line OpenSSH host public key from an independent trusted source. The client checks it before presenting the reader identity. It ignores SSH agents, client configuration and default keys.

```sh
# Create .venv first with python3 -m venv .venv if needed.
.venv/bin/python -m pip install -r examples/local/requirements-ssh.txt
```

Keep dedicated key files in a protected operator directory outside the project. This POSIX example accepts unencrypted OpenSSH or PEM private keys owned by the operator with mode 0400 or 0600. TLS loads the checked files through `/dev/fd`. Public key and certificate files must belong to the operator or root and deny group and other writes. File symlinks are refused. Keep the files stable through redemption. The operator manages them, including removal. Never supply credentials in CLI arguments, proposals, URLs or chat.

**Plan format.** `./oasi context` advertises the selected route in `inspection` with `version: "v1"`. It excludes local key paths and credential values. Copy `inspection.authentication` into the compact plan's top-level `authentication` field or the full request's `integration.method.authentication`. The following fragment shows the operation and parameters for `plan.inspect`. The step also needs its usual `manual` and `reference` members.

```json
{
  "operation": "GET",
  "parameters": {
    "origin": "https://api.example.org",
    "path": "/v1/inventory",
    "select": ["items", "0", "version"]
  }
}
```

For SSH use `SFTP_READ`, the advertised SSH origin and the exact advertised remote path. For HTTPS review the path and query before approval. The selector must identify one short JSON scalar. The host reads at most 1 MiB plus one overflow byte at redemption after the live grant check. An incompatible request stops before credential input. A failed read consumes the grant and releases no evidence. Check the preview and confirm removal before sharing.

**Origin binding.** For a dedicated HTTPS token read, you may also bind the destination with `--token-origin https://api.example.org --header Bearer`. Supply both flags. The header may also be one of the three allowed API key names. Use `inspect_origin` and `inspect_authentication` from the context. The declaration is mandatory even when the host already knows the header. These flags cannot be combined with `--auth-method`. The host reserves `GET` and `SFTP_READ` for bound inspections and rejects an unbound or mismatched request before review. A failed operation cannot fall back to a manual read.

**Tests.** Build the broker and run the local suite with the optional SSH dependency and OpenSSL installed. The HTTPS and SSH tests generate temporary identities and use loopback listeners. No provider account is required.

```sh
cargo build --locked -p oasi-cli --example broker
.venv/bin/python -B -m unittest discover -s examples/local
```

### Standalone CLI

For the isolated macOS planner, use `./oasi run --wire` or `./oasi lab --wire` and enter a goal in Terminal. The isolated process has no direct project access, so reviewed project reads are enabled automatically. The caller redeems approved build grants through the preview step. It stops at the first use decision or blocker and releases all bindings on exit.

### Optional local operation examples

Use `--local-bindings` to run these examples. Supplying an explicit PostgreSQL or output binding also enables them. The following bindings support single use for up to 60 seconds under `urn:oasi:trial:once:v1`. PostgreSQL reads also support a [recurring grant](#recurring-read-permissions). The full request shape and parameters are in [the local binding instructions](local_bindings.txt).

| Resource | Phase | How the operator binds it |
| --- | --- | --- |
| Local project in reviewed mode | Build | Select a directory at review or supply `--project PATH`. Approve a bounded filename index, literal search or source excerpt. The host captures that evidence after approval. |
| Public HTTPS origin chosen by the agent | Build | Review one live GET for documentation or one projected metadata field. The request happens during provisioning. Check outgoing URL parameters before approval. |
| PostgreSQL metadata | Build | Select a trusted read-only libpq service in Terminal or supply `--pg-service NAME`. A describe grant exposes only column names and types for a specified table. |
| PostgreSQL data | Use | The host checks a TLS read-only session and plans the exact operation with EXPLAIN. Choose named counters for the current database, a filtered count or named columns from one table with a limit and optional ordering. The application query stays unexecuted. |
| New local file | Use | Select an existing directory at review or supply `--output PATH`. The grant binds one filename, exclusive creation and up to 64 KiB of text. The test never creates the file. |

For one-use trial requests, omit `integration.method.authentication` except when `parameters.auth` is `token`. For that case declare the exact Bearer or API key method and independently verify the exact origin. Bind it at startup with `--token-origin https://api.example.org --header Bearer` or select it at review. All three API key headers are also supported. Supply only a dedicated short-lived read token at the hidden prompt. Keep tokens out of chat, URLs, source files and wire messages. Review every preview for sensitive data before sharing.

A remote database needs a reachable, trusted libpq configuration with the correct hostname, CA and a dedicated reader role. Install the optional adapter below. A hosting-provider key does not establish a SQL connection. For disposable tests only, `--postgres CONTAINER DATABASE ROLE` accepts the isolated, digest-bound local PostgreSQL container used by the test suite. A verified plan can still fail at use.

The host binds a specific operation to an existing permission. It does not create provider IAM policies, install an agent-authored connector or run arbitrary SQL. Scheduling, formatting, notification delivery and execution belong to the application.

### Recurring read permissions

With local examples enabled, the host advertises `urn:oasi:trial:recurring:v1` through `./oasi context`. This is a deployment profile using the existing draft-01 messages. It supports the `use` phase for PostgreSQL `metrics`, `select` and `count`. Other services and file writes need independent authorization. A recurring grant never starts a background task.

1. Use the advertised profile and add an integer `interval_seconds` to the operation parameters. Copy the full parameters object into the single permission's `constraints.scope`. Optionally set `constraints.max_uses` to an integer of at least two.
2. For a named deployment, include `environment`, `application` and `database` in both places. The operator supplies a trusted mapping to a libpq service in Terminal, or at startup with `--pg-service NAME --pg-target ENV APPLICATION DATABASE`. The host checks the mapping, verifies the live database name and rejects disposable containers for named targets. The environment and application labels depend on the operator's independent knowledge of the service.
3. Check the displayed target, frequency, lifetime and any use cap before approval. The default lifetime is one hour. Set `--recurring-ttl SECONDS` to change it, up to 86400 seconds and strictly longer than the interval. Closing the Authority revokes the grant. The restricted CLI closes it on exit.
4. An in-process consumer may use the grant immediately, then no more frequently than the approved interval. Early and concurrent attempts cannot trigger a read. Each use checks the live route and plan in a fresh read-only transaction. Failed verification or execution closes the grant.

A profile error is returned before approval. Correct the proposal using the new request ID from `./oasi context`.

## Optional synthetic conformance exercise

Use `./oasi fixture` to replay the independent weather example. It generates an OpenAPI document, goal and randomized identifiers. The separate in-memory service can deliberately over-provision one field.

### Three independent cases

| Run | Operator action | Expected terminal decision |
| --- | --- | --- |
| `./oasi fixture --chat --wire` | Approve the correct field | `granted` after verification, with one live binding |
| `./oasi fixture --chat --case deny` | Press Return | `denied` before installation |
| `./oasi fixture --chat --case excess --wire` | Approve the correct field | `failed` because the service also installed a second field. Both rights are removed. |

**OASI PASS** means the observed sequence, installed rights and decision match the selected case, with `data_reads=0`. Denial is always respected. Choosing an outcome different from the selected case prints **OASI CASE NOT MET**. Scripts, operator-supplied results and model-authored decisions cannot complete this test.

The service runs in memory and its hostnames use `.invalid`. Its permission registry is independent of the Rust broker. No weather endpoint, cloud account, database or Docker installation is needed. The test exercises a known profile. It does not establish that an arbitrary API supports provisioning or that the caller has real provider credentials.

### Optional application probe

```sh
./oasi fixture --chat --wire --probe
```

After the protocol verdict, a separate local consumer uses the grant to read the single integer field and tries the same handle again. **APPLICATION PROBE PASS** requires one read and a refused replay. A probe failure leaves the OASI decision unchanged. The chat receives a decision transcript only. The handle is bound to the local subject, original request, live permissions and a 60-second lifetime. The host closes any remaining access on exit.

## Run the reporting application

```sh
./oasi demo --chat --wire
```

Open a fresh Codex chat in the repository and paste the suggested goal printed by the terminal. The agent gets the host instructions and a fresh ID from `./oasi context`, then sends one JSON object at a time through `./oasi submit`. Keep the terminal for your decisions. Ctrl+C shuts down the test and removes the temporary project and database. Approved exports remain in a new directory under `oasi-results/`.

For a stronger test, use `./oasi demo --wire` without `--chat`. The host starts a separate restricted Codex CLI. Repeat with `./oasi demo --empty --wire` to test the negative branch.

Each demo run creates a synthetic deployment with a new provider name and table, a development configuration pointing to the wrong database, and a real disposable PostgreSQL container. The agent sees the goal and available operations. It must discover the provider through approved excerpts. The current table is absent from the source files. Only a separate, temporary HTTPS API returns the mapping. Its synthetic hostname resolves inside the host to a loopback listener with a per-run certificate. The host checks both the name and the certificate. No real cloud service or existing database participates. Other provider calls are disabled in the demo.

| Check | Expected observation |
| --- | --- |
| Discovery | The agent cites the deployment and worker code in its proposed database read. |
| Provider | A separate approved GET releases the current table name. The agent cites the GET result in its database request. |
| Scope | The requested count excludes retries, cancellations and completed jobs. |
| Normal run | PostgreSQL returns 2. The script and a text report containing 2 are saved. |
| Empty run | PostgreSQL returns 0. Only the script is saved. |
| Denial | Press Return on the count request. No count is executed or report exported. |

The host prints **APPLICATION PASS** after the agent submits `done` only if the cited evidence, HTTPS result, target, filters, query result, script input, output and approved exports match the fixture. The verdict uses observed events independently of the model's summary. **APPLICATION INCOMPLETE** also covers deliberate denials. Passing one case does not prove that arbitrary generated code is correct. Inspect the script before running it.

### Reporting application decisions

- **APPROVE** permits the displayed operation once. Review the purpose, provider, target and scope. Return denies it. The Rust client and server check the ordered decisions. The reporting application uses each grant immediately and discards it.
- **SHARE** releases the reviewed project or HTTPS result to Codex. Source files can contain secrets. Decline if you see sensitive data. A released fact cannot be recalled.
- **RUN** executes the proposed CommonJS code with approved use results on stdin inside a disposable Docker container without networking or host mounts. It is a workspace computation outside the protocol. Docker receives the source as a command argument. Keep secrets out.
- Each file export requires a separate OASI grant. The host creates only new files. A saved script consumes JSON input. It carries no database access or scheduling rights. Repeating the database read requires a fresh grant.

### Run the reporting application on your project

```sh
./oasi report authority --project /path/to/project --wire
```

In a fresh chat, give a goal without naming the provider. For example

> Use ./oasi context and ./oasi submit for every access. Check the deployed service for terminal failures, create a reusable script and export a report only if there are failures. Wait for my decisions in Terminal. Do not access files, the network or databases directly.

For the restricted CLI, use `./oasi report run --project /path/to/project --wire` and enter the goal in Terminal.

The agent can inspect a bounded index, search for a literal string (paths and line numbers only), and request specific excerpts of documentation, infrastructure and application source. When a project is bound, the host requires the proposed deployment name in a previously released excerpt cited by the request. This checks the citation. The operator judges relevance, freshness, target identity and whether the chosen permissions fit the goal.

### Two distinct access paths

**Provider discovery** can use one approved HTTPS GET to a public destination. Codex proposes the origin, exact path and response selection. The host checks DNS results, pins the address for the TLS connection, rejects redirects and releases only one scalar or a bounded public document. The request happens during provisioning after approval. The result is previewed before disclosure. Verify outgoing URL parameters carefully.

For authenticated discovery, the operator can independently bind a trusted origin at startup with `--token-origin https://api.example.org --header Bearer`. The other supported headers are `X-Auth-Token`, `X-API-Key` and `Api-Key`. The reporting context advertises only the public declaration in `token_authentication`. A token request must use it at `integration.method.authentication` and match the independently bound origin. Only enter a dedicated, short-lived, read-only token at the hidden terminal prompt after checking the exact endpoint. No key is requested in chat. Revoke any temporary credential after the test. The host never reads a cloud CLI profile.

**Database use** requires a separate grant. Hosting a database on a cloud VM does not imply the hosting API can query it. Codex proposes a structured count with filters. The operator can select an existing libpq service by name at review or provide `--pg-service NAME` at startup. The connection must already be reachable, for example through a private network. Use a dedicated reader role and a trusted libpq configuration with the correct hostname, CA and authentication. The host requires verified TLS, a read-only transaction and a successful query plan. Only the integer is released. The grant limits what the host exposes to the integration. It does not reduce the underlying account's privileges.

For a deliberately local test, use `--postgres CONTAINER DATABASE ROLE` instead. This requires a running local Compose PostgreSQL container based on an official image, with an authorized role that can connect locally without a password. The Docker host binds a single count by container ID. A query can still fail after a grant. Do not substitute a development database for the deployment you meant to check.

Missing access results in an explicit blocker. The host never asks the user to enter a query result. It does not grant infrastructure administrator rights, create cloud policies, provision an SSH tunnel or run arbitrary SQL. Infrastructure metadata alone cannot verify a failure count.

## Trust boundaries and setup

An existing agent chat retains its normal permissions. This mode tests the protocol with a cooperative client. It cannot stop that client from bypassing the host. The private Unix socket assumes a single trusted local user. Another process running as the same user could also submit a request. [Authority settings](authority.json) identify local roles, without remote authentication.

In restricted mode the trusted CLI reads its own login, with a temporary home, disabled shell and app tools, no attached terminal and a macOS sandbox restricting access to the user's files and outbound TCP to port 443. The goal and approved results go to Codex. There is no unrestricted fallback. This experimental profile is specific to macOS and the tested CLI.

Use Python 3.10 or later and stable Rust for the protocol lab. The reporting demo also needs OpenSSL with `req -addext` and trusted local Docker images `postgres:17-alpine` and `node:24-alpine`. No images are pulled by the launcher. Standalone planning requires a signed-in Codex CLI with file-based login. For remote PostgreSQL, install the optional adapter in the repository virtual environment.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r examples/local/requirements.txt
```

The launcher runs an incremental build of the broker before starting the Authority. Run the tests from the repository root.

```sh
cargo build --locked -p oasi-cli --example broker
cargo test --locked -p oasi-cli --example broker
python3 -B -m unittest discover -s examples/local
OASI_TEST_DOCKER=1 python3 -B -m unittest discover -s examples/local
```
