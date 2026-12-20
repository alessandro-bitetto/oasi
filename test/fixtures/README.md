# Local TLS fixtures

[`tls-cert.pem`](tls-cert.pem) and [`tls-key.pem`](tls-key.pem) are the public test
certificate and matching private key used by [the primitive tests](../primitives.test.js).
Anyone with this checkout can read the key. Use these files only for the local test
server. Never install the certificate as a system trust anchor.

From the repository root with dependencies installed, run the focused tests with
`node --test test/primitives.test.js`.
