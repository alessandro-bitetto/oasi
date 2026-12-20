# Python interoperability client

[`oasi_client.py`](oasi_client.py) implements the client side of OASI `0.0.1-draft`.
It uses the Python standard library and `cryptography`. Run it from source to study
the messages, test another implementation or reproduce the [interoperability
trial](../../trials/README.md#a-second-client).

The original author worked from the [protocol](../../spec/oasi.md), [vectors](../../spec/vectors/)
and [example messages](../../spec/examples/) without reading the JavaScript implementation.
The trial led to clarifications in the specification and corrections in both implementations.
The client is experimental and ships as a single module.

## Check the client offline

Run these commands from the **repository root**. Use Python 3.12 or 3.14 and a fresh
virtual environment. Once `cryptography` is installed, both checks run locally.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r clients/python/requirements.txt
.venv/bin/python clients/python/check_vectors.py
.venv/bin/python clients/python/deviations.py
```

[`check_vectors.py`](check_vectors.py) checks published messages, keys, expected
values and refusals. [`deviations.py`](deviations.py) gives the client valid and
deliberately malformed responses through a simulated Authority.

## Run a local exchange

First install the [Node.js dependencies](../../README.md#try-it-offline).
Start the [test Authority](../../trials/interop/authority.js) in another terminal
from the repository root.

```sh
node trials/interop/authority.js 47210
```

This starts an Authority and the toy Notes service on loopback ports 47210 and
47211. The Authority normally approves automatically. Purposes containing
`refuse me` trigger a denial and `hold me` delays approval for five seconds.
Keep this fixture confined to disposable local tests.

Back in the first terminal, inspect the metadata and run the complete interoperability
test. [`interop.py`](interop.py) expects the fixture's permissions and approval rules.
It makes requests, uses the resulting credentials and tests erroneous messages.

```sh
.venv/bin/python clients/python/oasi_client.py metadata http://127.0.0.1:47210
.venv/bin/python clients/python/interop.py http://127.0.0.1:47210
```

The expected totals are 87 vector checks, 183 deviation checks and 73 interoperability
cases. Check each script's exit status and summary.

## Read the operations notebook

With the same fixture running, open a Python session in the first terminal.

```sh
PYTHONPATH=clients/python .venv/bin/python
```

This example keeps the client signing key separate from the subject key that opens
the grant. It retains the signed request so it can check the decision and revoke the
grant after use.

```python
import oasi_client as oc

client = oc.OasiClient("http://127.0.0.1:47210", oc.generate_key())
service = client.metadata()["services"][0]["service"]
subject = oc.generate_key()
request, decision = client.request(
    service, "notes-reader", subject,
    [{"id": "notes.read", "parameters": {"notebook": "ops"}}],
    "Read the operations notes", 600,
)
try:
    if decision.status == "pending":
        decision = client.wait_for_decision(request, timeout=30)
    if decision.status != "granted":
        raise RuntimeError(decision.status)
    holder = oc.HttpCredential(decision.open_credential(subject), decision.expires)
    response = holder.send("GET", service + "/notebooks/ops/notes")
    print(response.status, response.body.decode())
finally:
    print(client.revoke(request).status)
```

Expect HTTP 200, the notes and a final `revoked`. Stop the fixture with Ctrl+C.
For an Authority that asks a person to decide, show the pending approval link and
code before polling. Check [grant evidence](../../spec/oasi.md#43-evidence) before
using a real grant and check `evidence.removed` on the final decision. Keep private
keys and opened credentials out of logs.
