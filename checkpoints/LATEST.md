# Latest checkpoint

**CP-005** — 2026-12-07

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-005-test.txt` after that script is run. Earlier evidence stays
in `evidence/`.

## Hybrid handshake

`mh-hybrid` completed one loopback TLS 1.3 session with rustls 0.23.46 and
aws-lc. The only key-exchange group offered was `X25519MLKEM768`. The only
cipher suite offered was `TLS13_AES_256_GCM_SHA384`. A client limited to
classical `X25519` was rejected.

This is not the Mini Horizon session plane. `anp-core` at `d1d754c1` is
linked. `ReleaseGate::ANP_READY` is false, so no ANP transport is started.
`negotiate` still returns `HybridUnwired` when a caller only names the hybrid
profile. `Runtime::production()` is still refused.

aws-lc contains C and assembly. The build needs CMake.

## Still closed

Section 17 two-host acceptance is `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.

## Next gap, in order

1. Keep ANP closed until `ReleaseGate::ANP_READY` is actually flipped upstream.
2. Persist the connector registry through a real SSDB engine.
3. Only then attempt two independently configured hosts and an external MCP client.

## Parallel reconciliation candidate — CP-005 + M14 qualification branch

Preserves CP-005's canonical ANP release gate, one-host hybrid TLS evidence, sidecar and remote-effect denial, host and release contracts. Includes the M14 branch's scoped connector lifecycle, canonical AMF gateway and fresh discovery/result disclosure checks. The SDK now owns a mutex-protected connector directory to share with the dispatch boundary. The standalone mh-mcp crate remains a separate laboratory fixture; it is not the SDK execution path. Previous branch checkpoints remain in Git ancestry. The merged graph and SDK require a fresh locked build and test run; prior evidence applies only to its original commits. No production or two-host acceptance is claimed.

Parallel M14 local I/O implementation: bounded async stdio discovery on independently provisioned local endpoints, strict canonical JSON parsing, version/response fencing and fresh lifecycle before AMF catalogue staging. It is an actual transport adapter for local streams only, not external authenticated remote MCP or execution. MH-P03 remains pending; no release gate changed.
