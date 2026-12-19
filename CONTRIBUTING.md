# Contributing to OASI

The draft and the Rust implementation evolve together. Implementations in other languages are welcome.

For user-visible changes, add a dated entry under Unreleased in the [changelog](CHANGELOG.md). Identify the affected protocol draft, implementation or instruction package. Describe any compatibility impact and the steps an existing host needs to take. Use one project-wide draft tag and keep the protocol, instruction manifest and package metadata in sync.

For a proposed protocol change, describe the goal and show the smallest exchange that needs the change. Explain how an older implementation should respond. When possible, include a positive and a negative fixture in [conformance](conformance/README.md).

For an interoperability report, include the draft version, input messages, expected result and observed result. Use fictional hosts and synthetic data. Remove credentials, private endpoints and identifying details.

## Local checks

Use stable Rust with rustfmt and Clippy, and Node.js for the JavaScript syntax check. The schema check also uses Python 3 and a JSON Schema validator with URI support.

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked --all-targets
node --check crates/oasi-playground/web/app.js
python3 -m unittest discover -s examples/scaleway
python3 -B -m unittest discover -s conformance/campaign
python3 -m venv .venv
.venv/bin/python -m pip install 'jsonschema[format]>=4.22,<5'
.venv/bin/python -m pip install -r examples/local/requirements-ssh.txt
cargo build --locked -p oasi-cli --example broker
.venv/bin/python -B -m unittest discover -s examples/local
.venv/bin/python conformance/check.py
.venv/bin/python -B conformance/interop/baseline.py
cargo build --locked -p oasi-cli --example preparation --example interop
.venv/bin/python -B conformance/preparation/check.py
.venv/bin/python -B conformance/preparation/interop.py
.venv/bin/python -B conformance/interop/run.py
.venv/bin/python -B conformance/interop/delegation.py
.venv/bin/python -B conformance/preparation/usage.py
.venv/bin/python -B -m unittest discover -s conformance/simulations
.venv/bin/python -B conformance/simulations/simulate.py --report target/simulations.json --html target/simulations.html
```

The schema check and Rust examples run locally after dependencies are installed. For license terms, see [Licensing](LICENSING.md).
