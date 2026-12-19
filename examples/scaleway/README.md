# First access to a Scaleway database

This optional operator check starts with no cloud credentials in OASI. An operator can test a real, dedicated application key against one existing Managed PostgreSQL or MySQL instance. The Playground runs separately and never needs this key. The operator acts as both Authority and Provisioner in a single trusted terminal. This example grants one status snapshot and never delegates the provider key.

## Before the first read

1. **Authority.** Review the target project, region, instance UUID, operation and expiry. The proposed [IAM permission set](https://www.scaleway.com/en/docs/iam/policies-permissions/permission-sets/) is `RelationalDatabasesReadOnly` for one project. This allows database listing and reads across that project. Managed Databases are absent from the [resource-level conditions list](https://www.scaleway.com/en/docs/iam/policies-permissions/supported-products-resource-level/). If only one instance is approved, stop here. A trusted intermediary must enforce that narrower scope before granting access. Keep the broader key away from the agent.
2. **Provisioner.** After approval, an existing authorized administrator uses the [Scaleway console](https://www.scaleway.com/en/docs/iam/quickstart/) to create a dedicated IAM application and attach a policy containing only the reviewed permission set on the approved project. A human can do this with their existing session. A previously delegated installer can perform the same operation within its mandate.
3. **Review.** Check the application's direct policies, group memberships, organization-wide rules for all applications, project scope and conditions. Check for additional effective permissions. If the review fails or is incomplete, stop. Have the administrator [generate a short-lived API key](https://www.scaleway.com/en/docs/iam/how-to/create-api-keys/) for that application and confirm its bearer and expiry. Keys inherit their bearer's rights.

## Run the OASI exchange

From the repository root, replace the region, project UUID and instance UUID with the approved target. Use an interactive terminal with Rust and Python 3.9 or later.

```sh
cargo run --locked -p oasi-cli --example scaleway -- \
  fr-par 11111111-1111-4111-8111-111111111111 22222222-2222-4222-8222-222222222222
```

Review the emitted request. Declining exits before the probe. Typing `APPROVE` authorizes the trusted operator to fetch one instance record and release the status alone. Enter the dedicated application key at the hidden prompt. The example makes no IAM changes.

The example profile `urn:oasi:example:status-snapshot:v1` limits the consumer to one verified observation. During provisioning the operator probe checks the project, region and instance, discards the raw response and retains only a known status value. If that check fails, the host emits `failed`. Only after the verified snapshot is bound to the request and a local grant is issued can the consumer receive it once. The handle dies with the process and expires after at most 60 seconds. Protocol messages and operator prompts go to stderr, the single JSON result goes to stdout. Request metadata includes your target identifiers. Keep logs private.

The verified scope is the snapshot available to the consumer. The upstream credential can cover a whole project, so its independent IAM review remains essential. This local example assumes a trusted operator and terminal. It provides no remote authentication or persistent grant service.

## Run just the provider probe

For a standalone diagnostic without an OASI exchange, run the underlying operator tool directly.

From the repository root, replace both synthetic UUIDs and the region with the approved target. Use an interactive terminal and Python 3.9 or later.

```sh
python3 examples/scaleway/status.py \
  --project 11111111-1111-4111-8111-111111111111 \
  --region fr-par \
  --instance 22222222-2222-4222-8222-222222222222
```

Enter the dedicated application's secret key at the hidden prompt. Keep personal or administrative keys out of this check. The script ignores the local Scaleway CLI profile and environment credentials. It sends a single [Get a Database Instance](https://www.scaleway.com/en/developers/api/managed-database-postgre-mysql/database-instances) request directly to `api.scaleway.com` over HTTPS. Scaleway returns instance metadata. The script checks the instance, project and region before printing just the status, such as `ready`. It performs no SQL queries.

Exit code zero means the status read succeeded. Even `error` can be a valid instance status. A failed read prints no status and exits nonzero. A successful read alone cannot establish OASI's `verified` state.

**Cleanup.** Revoke the key after the check, including on failure. Remove the test policy and application if created specifically for this check. Verify their removal in the console.

Run the offline tests with `python3 -m unittest discover -s examples/scaleway`. They mock the HTTPS connection and the secret prompt.
