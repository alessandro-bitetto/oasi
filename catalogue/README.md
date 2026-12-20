# Service catalogue

[`index.json`](index.json) lists 21 service descriptions in the
[OASI catalogue format](../spec/descriptions.md#122-catalogues). Each description
defines the permissions a client may request and the procedures a generic Authority
can run on the owner's behalf.

## Find and inspect a description

Run these commands from the repository root with the [dependencies installed](../README.md#try-it-offline).
The first command searches the public index at `https://oasi.dev/catalogue/index.json`.
The other two read the local copy.

```sh
node bin/oasi.js find gitea
node bin/oasi.js description check catalogue/gitea.json
node bin/oasi.js description show catalogue/gitea.json
```

Pass `--catalogue` with another index URL to change the source. Repeat it to search
multiple catalogues. With a service URL as the first argument, `find` also looks for
a document at `/.well-known/oasi` on that origin. A self-hosted installation may have
no fixed service URI in the index. Search by product name in that case.

## Read the evidence

The entries in this collection were written by agents. Read `provenance` for the
sources, author and recorded edits. The [catalogue trials](../trials/README.md)
document the test conditions and limitations.

| Record | What it establishes |
| --- | --- |
| 14 entries with `provenance.tried` | The acceptance test passed on a disposable local installation of the named version. Thirteen read permissions back from the service. One used probes. |
| Seven entries without `provenance.tried` | These hosted drafts passed static checks. They have no acceptance run on a live provider account. |

The [333-service suite](../trials/suite/README.md) is a separate experiment. Its
rehearsals use synthetic service responses. They do not add tested integrations to
this catalogue.

Before running a description, review the entire document. Confirm the network
destinations, privileges needed to connect, baseline access every new identity gets,
scope of each probe, expiry and removal procedure. Use disposable resources and an
isolated account with only the required administrative rights. A listed description
can create users, change permissions or issue tokens.

## Add or correct a description

1. Follow the [authoring guide](../spec/descriptions.md#11-writing-a-description-for-a-service-you-have-never-seen).
   Put the JSON file in `catalogue/`. Supply installation addresses and credentials
   as connection inputs. Keep secrets and personal account data out of the file.
2. Run `description check` and `description show`. Prepare a
   [rehearsal](../spec/descriptions.md#101-rehearsal) with synthetic responses and run
   `description rehearse`. Review all warnings.
3. Run the [acceptance test](../spec/descriptions.md#10-acceptance-test) with
   `--pairs all`. Supply existing resources with `--with` and `--outside`. The test
   can grant access to **both** resources, so both must be disposable. Where the
   service enforces expiry, include `--expiry` with a duration within the description's
   limits. Inspect skipped checks, removal evidence and any remaining identities.
4. Fill `provenance.written_by` and `provenance.documents`. For a live test, record
   `tried.against` with the service and version, `tried.on` with the date, and
   `tried.result` and `tried.observation` from the report. Leave `tried` out for a
   draft with no live test and describe the unverified assumptions.
5. Run `node tools/make-catalogue.js` to regenerate the index and `node --test` to
   check the repository. Include the description and updated index in your change.

For a concrete acceptance test, start the example service in the
[Notes walkthrough](../README.md#get-a-grant-on-your-machine). While it is running,
use this command from the repository root.

```sh
node bin/oasi.js description test examples/notes/notes.json \
  origin=http://127.0.0.1:4181 admin_token=demo-admin \
  --with notebook=ops --outside notebook=finance --pairs all --expiry 10
```

The token in the example is synthetic. Use a private JSON file with `--connection`
or environment variables named `OASI_CONNECTION_<INPUT>` for real connection values.
