# Decision traces for OASI draft-01

This experiment compares the Rust client's responses with a language derived from
[section 6 of the tested draft](https://github.com/alessandro-bitetto/oasi/blob/draft-01/specification/draft-01.md#6-observe-the-decision-sequence).
It uses the client, core and [calendar fixtures](https://github.com/alessandro-bitetto/oasi/blob/draft-01/conformance/README.md)
from repository revision `draft-01`.
Follow the
[reproduction instructions](../README.md#reproduce-the-results) to run from the pinned checkout. A stable Rust
toolchain supporting edition 2024 is required. The reported run used Rust 1.100.1.

```sh
cargo fetch --locked --manifest-path paper/experiment/Cargo.toml
cargo run --release --locked --offline --manifest-path paper/experiment/Cargo.toml --bin oasi-traces
```

The fetch can be skipped with a populated Cargo cache. The test itself uses
local files, a fixed clock and no network. A mismatch fails the run.

## Word oracle

Each symbol names a single canonical decision fixture.

| P | O | D | A | I | V | G | F |
| --- | --- | --- | --- | --- | --- | --- | --- |
| pending | offered | denied | approved | provisioning | verified | granted | failed |

The program enumerates every nonempty word of length at most six. This includes
the shortest successful exchange with up to two extra observations. Each word
starts a fresh `oasi_client::Exchange` with the fixture request, fixed parties and
Unix time 1900000000. At each position it checks the return value of `receive`
against an oracle over the prefix seen so far. The first rejection stops replay.

The oracle removes leading P symbols and collapses runs of identical A, I or V
symbols. It accepts precisely the empty string, O, D, A, AF, AI, AIF, AIV,
AIVF and AIVG. Only AIVG returns a candidate grant, which must equal the
fixture. The oracle uses no implementation transition functions. Repeated
terminal observations are errors for this client, even though a server may
return a cached terminal response to a retry.

## Observations

```text
length words accepted rejected accepted_with_grant rejected_after_grant
1 8 4 4 0 0
2 64 7 57 0 0
3 512 13 499 0 0
4 4096 25 4071 1 0
5 32768 46 32722 4 8
6 262144 79 262065 10 96
Distinct nonempty prefixes tested: 768 (174 valid, 594 first errors)
Binding: 0 accepted, 37 rejected
Permissions: 1 accepted, 7 rejected
Retries: 1 accepted, 7 rejected
Expiry and replay: 1 accepted, 5 rejected
No mismatches.
```

Of 299,592 words, 174 were accepted throughout, including 15 ending in a
candidate. Of 299,418 rejected words, 104 had already returned a valid
candidate before rejecting a trailing decision. For example, AIVGG returns
a candidate at position four and rejects position five.

Many words share their first error. Counting only words with the first error
at the final position gives 594 distinct shortest rejected prefixes. This
also follows by subtracting the number of accepted words at each length
from eight times the accepted count at the preceding length, starting with one
empty word. The 768 distinct tested prefixes include those 594 and the 174
accepted words.

## Additional checks

The program checks 59 individual calls on decisions that each pass structural
validation. Setup calls are excluded from these totals.

- **Binding.** Independently replace the request ID, revision, service or
  Authority in each of the eight fixtures. Replace the Provisioner wherever
  present. Each altered fixture follows a shortest legal prefix.
- **Permissions.** Use a synthetic method with two required permissions,
  one constrained. Try the exact grant, then separately remove, add, reorder,
  change the resource, change the action, remove a constraint or change its
  value. Only the exact grant succeeds.
- **Retries.** Retry P, A, I and V with a changed reason or an added optional
  extension. Only a changed pending reason succeeds.
- **Expiry and replay.** Present the grant one second before expiry, at expiry
  and one second later. Follow each attempt on the same exchange with a grant
  whose expiry is ten seconds later. Only the original pre-expiry call succeeds.

The experiment evaluates decision handling for one bound revision at a time.
The status alphabet is finite, the payload variants are selected examples,
and the measured prefix checks overlap. The test assumes trusted observations.
It cannot establish identity, provider-side permissions, revocation, actual
grant use or the behavior of an agent planning an integration.
