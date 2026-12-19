# Verifying Access for Agent-Designed Service Integrations with OASI

This directory contains a manuscript and its reproducibility materials.
The [draft-01 tag](https://github.com/alessandro-bitetto/oasi/tree/draft-01) contains the implementation, the eight decision states and all experiments.

## Reproduce the results

Start from the repository root at the tested tag. For a fresh checkout run

```sh
git clone --branch draft-01 https://github.com/alessandro-bitetto/oasi.git oasi-study
cd oasi-study
```

Use Rust with Cargo (tested with Rust 1.100.1) and Python 3 (tested with 3.14.5).
Python needs only the standard library. The first two commands populate Cargo's
dependency cache. All subsequent steps run offline, using the default Cargo
target directories.

```sh
cargo fetch --locked
cargo fetch --locked --manifest-path paper/experiment/Cargo.toml
cargo run --release --locked --offline --manifest-path paper/experiment/Cargo.toml --bin oasi-traces
cargo run --release --locked --offline --manifest-path paper/experiment/Cargo.toml --bin observer
cargo build --locked --offline -p oasi-playground
python3 paper/playground.py
```

* **Client.** The trace driver enumerates the words in Table 1 and checks
  the client at each visited prefix. See [the oracle and expected counts](experiment/README.md).
* **Observer.** The negative control crosses four simulated installed permission sets
  with the same four possible reports. It calls the real Rust session and client
  for each pair. The server sees only the report. All four candidate transcripts
  compare equal, and three of the four have mismatched installed permissions.
  Equality is over parsed decision values. No actual provider permissions are changed.
* **Playground.** The Python driver launches its own simulator on a temporary
  loopback port and stops it on exit. With a custom Cargo target directory, pass
  the compiled binary path as its only argument. It checks all decision sequences,
  distinguishes the two failure reasons, tests read and revocation behavior
  and prints the counts in Table 2. A failed check exits with a nonzero status.

```text
mode granted broader failure denied
manual 3 3 3 0
delegated 3 3 3 0
policy 1 1 1 6
```

No API key, cloud account or model is required. The counts measure deterministic
cases. They do not estimate the probability of a faulty installation.

## Compile the paper

Run `pdflatex -no-shell-escape -halt-on-error main.tex` twice from the directory
containing the manuscript. The bibliography and figure are embedded. The tested
TeX Live 2026 environment includes Latin Modern, geometry, AMS math and fonts,
booktabs, array, microtype, fancyhdr, PGF/TikZ and hyperref.

In the development checkout, `python3 paper/build.py` from the repository root
also prepares the PDF, plain-text metadata and an archive of the manuscript
and ancillary source files in `output/pdf/`. Only the listed experiment sources
and instructions are included alongside the TeX file. The build performs no upload.
