# OASI for Rust

The `oasi` crate, version `0.0.1`, builds **unsigned request payloads** for OASI `0.0.1-draft`. It validates the public P-256 key, common request fields, permission uniqueness and parameter text. The application supplies trusted metadata, a fresh message ID, the time and the Subject's public key.

## Use the crate

From the repository root, run `cargo test --locked`. To depend on this source from another Cargo project, use a relative path to `clients/rust` or pin the Git tag.

```toml
[dependencies]
oasi = { git = "https://github.com/alessandro-bitetto/oasi.git", tag = "v0.0.1-draft", version = "=0.0.1" }
```

## Build the Notes request

The fixed ID, time and public coordinates below belong to a test fixture. For a live request generate an ID with at least 128 bits of randomness, use the current Unix time and keep the Subject's private key with its holder.

```rust
use oasi::{Permission, Request, SubjectKey};

let request = Request {
    id: "pZ0s1mE8rT7uQx3vB4nKdw".into(),
    time: 1797768000,
    authority: "https://authority.example".into(),
    service: "https://notes.example".into(),
    subject: "ops-digest".into(),
    key: SubjectKey::from_coordinates(
        "MkIjIfEVPoVYs5m9wOk1fBHjg0auvThHSUFbFDz3-RQ",
        "0yuQlbpH6R-q2s5bBYOrlVwPp_iTHSLF-agBNVaMzC0",
    )?,
    permissions: vec![Permission {
        id: "notes.read".into(),
        parameters: [("notebook".into(), "ops".into())].into(),
    }],
    purpose: "Summarise the open operations notes for the Monday report".into(),
    ttl: 3600,
    client: Some("Example Agent Host".into()),
};
let payload = request.payload()?;
assert_eq!(payload["oasi"], "0.0.1-draft");
assert_eq!(payload["permissions"][0]["parameters"]["notebook"], "ops");
# Ok::<(), oasi::InvalidRequest>(())
```

## Integration boundaries

`Request::validate` checks the shape of the ID. The caller must ensure freshness and entropy. Use lower-case `https://` for the Authority URL, or `http://` on loopback. Times and durations are limited to integers below 2^53 for interoperability with JavaScript. Match the Authority and service identifiers exactly against metadata and check the service's own permission and duration rules separately.

This crate stops at the JSON payload. A complete client also signs and sends the request, checks signed replies and opens the credential. Follow the [protocol](https://oasi.dev/specification/0.0.1-draft/) and use the [test vectors](https://oasi.dev/vectors/0.0.1-draft.json) for those steps. Preserve the exact signed bytes for retries. The [JavaScript and Python implementations](https://github.com/alessandro-bitetto/oasi) demonstrate the full exchange.
