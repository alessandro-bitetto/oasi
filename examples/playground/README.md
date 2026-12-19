# OASI Playground

Follow an integration through discovery, admission, approval, installation, verification and use. The Rust host serves the web UI on loopback. It runs a new client exchange and server session for each request and keeps the latest 16 runs in memory. All people, credentials, data and cloud-side actions are simulated.

```sh
cargo run --locked -p oasi-playground
```

Open [127.0.0.1:8787](http://127.0.0.1:8787/). Use `-- --port 0` for a free port. Stop with Ctrl+C. Keep the listener local and use synthetic examples. Anyone with local access can play any role.

## Compare discovery with admission

1. Select the Atlas status example. Set both roles to **Delegated**, choose **Unadmitted subject** and select **Prepare request**.
2. The **Trust** tab shows the discovered Authority. This copy has the same actor, namespace and requested operation as the original integration. Its different subject has no admission. The Decisions tab stays empty and the host installs nothing.
3. Select **Try an admitted subject**. The host starts a fresh simulation. Inspect **Trust** to compare the owner's mandate with the Authority's admission for this specific subject. The decisions show the policy approving just the status read. Select **Run test read** to see the one permitted field.
4. Select **Revoke admission**. The host withdraws the admission, clears the simulated installation and blocks the next read. Earlier decisions remain visible. In a separate run, **Revoke grant** closes just the issued access. With manual roles you can also withdraw admission during review or setup.

The host builds the mandate from the operator's synthetic inventory for the selected service. It fixes the account and checks the actor, subject, issuer and namespace before the first decision. A mandate covers at most one hour in this simulation. The Authority and the host's identity issuer are simulated locally. The browser can choose a scenario but cannot submit its own trust records.

## Try the four role combinations

Select the bundled Atlas status read and **Exact permissions**. Change either setting and select **Prepare request**. Each delegate in this simulator has a specific job. The policy decides whether to approve the request. The installer applies an approved plan.

| Approval | Provisioning | What to expect |
| --- | --- | --- |
| Manual | Manual | Approve the request, apply the policy, verify access and issue the grant yourself. |
| Manual | Delegated | Decide as the owner. After approval, the installer applies the policy and the host verifies access. |
| Delegated | Manual | The policy approves. Access stays locked until you apply the policy, verify access and issue the grant. |
| Delegated | Delegated | The policy decides, the installer applies and the host verifies. Check every transition in Decisions. |

With delegated approval, try the database engine or calendar example. The policy only approves the bundled Atlas status read. To test failures after approval, choose **Excess permissions** or **Missing IAM rights**. The first exposes the entire response and fails verification. The second simulates a failure during setup.

The Inspector shows the immutable request, trust records, ordered decisions, effective permissions and a downloadable virtual workspace file called `integration.json`. Its contents describe the selected method. A downloaded file carries no access. Each synthetic grant lasts up to five minutes within the admission and mandate window. A test read runs outside OASI and checks the current binding, installed permissions and expiry.

## Plan a read in your own words

The default path uses exact examples and needs no model. On a Mac with the macOS 27 SDK and [Apple’s on-device model](https://developer.apple.com/documentation/foundationmodels/systemlanguagemodel) available, build and opt into the local planner.

```sh
cargo build --locked -p oasi-playground
swiftc -parse-as-library examples/playground/Planner.swift -o target/debug/oasi-apple
target/debug/oasi-playground --apple
```

Edit the goal, for example “Che motore usa il database di Atlas?”, then select Prepare request. The model receives the goal and short descriptions of the possible reads. It selects a field or declines. The host derives a constrained method and permissions from the local document. Check the selection before approving. The model can misunderstand a goal. It never writes privileged code or decides the policy.

## Use another API

```sh
cargo run --locked -p oasi-playground -- --openapi /path/to/synthetic.openapi.json
```

Start from [the database example](scaleway.openapi.json) or [the calendar](../calendar.openapi.json). Add one trusted local OpenAPI 3 JSON document with one HTTPS origin, concrete GET paths, unique operation IDs and an inline JSON object schema for a 200 response. Use a short unique one-line description and synthetic example on each string, integer or boolean field. The reader skips operations requiring path substitution, parameters, request bodies or server overrides. It supports up to 24 choices including the bundled fields. It never fetches a server URL or resolves external references.

Declare one named scheme in `security` with an empty list of scopes, such as `[{"reader":[]}]`. Define it inline under `components.securitySchemes`. The Playground accepts HTTP `bearer` or `basic`, `mutualTLS`, and `apiKey` in a header named `X-Auth-Token`, `X-API-Key` or `Api-Key`. A GET's own `security` replaces the document default. The reader skips operations with missing, empty, ambiguous or unsupported authentication. Inspect the selected mechanism in `integration.method.authentication`. Keep credentials out of the document.

The illustrative `urn:oasi:example:json-field:v1` profile describes one GET with a fixed path and one projected field. A `read` permission names the resource and requires the same field constraint. Only the host holds the upstream permission. The service response, installation and projection are simulated. The example uses no Scaleway credentials. See [the separate terminal example](../scaleway/README.md) for a live operator check.
