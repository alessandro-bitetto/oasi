# OASI draft-01 interoperability baseline

The [message rules](../../specification/draft-01.md#2-messages) require decimal preservation. The [provisioning profile](../../specification/provider-access.md) defines how to handle limited evidence and recover the original deadline. Each time row shows **client / host**. A candidate still requires host validation. Each row starts a fresh exchange or inspection.

| Case | Expected behavior | Observed |
| --- | --- | --- |
| equal | Match equal decimal limits | match |
| request | Reject a changed request limit | reject |
| mandate | Reject a changed mandate limit | reject |
| observation | Fail verification of changed effective rights | failed |
| t100-160 | Allow the original deadline | candidate / issue |
| t100-161 | Enforce the limit despite a retry | reject / block |
| t110-161 | Enforce the original deadline at the host | candidate / block |
| t110-170 | Client at its upper bound, host past its limit | candidate / block |
| t110-171 | Reject beyond both limits | reject / block |
| shorter | Use the earlier native expiry | grant 145 |
| longer | Fail verification above the approved deadline | failed |
| budget | Report an incomplete search with zero matches | 0 hits, non_text, search_bytes |
| hits | Report skipped input and the result cap | 50 hits, match_count, non_text |

**Numbers.** The [request](../plan-use.json), [mandate](../trust/mandate.json) and observed permission each start with a synthetic `constraints.limit` of `1.0`. Change only the named input to `1.0000000000000001` for the request or observation, or `0.99999999999999999` for the mandate. The harness injects original JSON tokens. Scope checks use the Rust parser and `TrustSession.resolve`. The broker separately checks an observation supplied over its private input.

**Time.** In `tR-E`, R is first receipt of approval and E is proposed expiry, in Unix seconds. The host approves at 100 for 60 seconds. Both sides see a repeated approval at 120, provisioning at 125 and verification at 130. At 131 the test separately offers the client and host the same proposed grant. It also checks that a second terminal delivery at 132 cannot reopen the client exchange. The client can bound expiry by R + 60. Only the host knows the original deadline of 160. If that deadline cannot be recovered, the host must withhold access. The two native expiry cases exercise the broker with approval through 160 and observations expiring at 145 or 161.

**Search.** The local host example searches four 2 MiB non-UTF-8 files followed by a text file with 51 matching lines. The first run exhausts the 8 MiB budget. Removing one invalid file lets the search reach the 50-match cap. The result annotations belong to the example host. An unmarked empty response cannot establish absence.

## Reproduce offline

Use Python 3.10+ and stable Rust with the locked dependencies already cached. Run from the repository root.

```sh
python3 -B conformance/interop/baseline.py
```

The [runner](baseline.py) runs a [broker test](baseline.rs) with a fixed clock and checks project search against generated files. No provider, network or live credentials are needed.
