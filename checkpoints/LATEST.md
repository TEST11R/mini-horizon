# Latest checkpoint

**CP-006** — 2026-12-08

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-006-test.txt`. Earlier evidence stays in `evidence/`.

## External MCP over hybrid TLS

`horizon-mcp` is a second process. The listener is rustls 0.23.46 / aws-lc,
`X25519MLKEM768` and `TLS13_AES_256_GCM_SHA384` only. The client pins the
laboratory certificate. The test covered `tools/list`, a bad token, an expired
token, an inert `tools/call`, and the AMF replay of that call. Cleartext input
was not accepted as MCP. The tool did not execute.

## ML-DSA-65 releases

`mh-release` signs with aws-lc `ML_DSA_65`. Verification rejects a flipped
signature byte and a different artifact. `LaboratoryInstall` writes only after
verification and rollback restores the previous bytes. Unsigned manifests are
still rejected. This is not an operating-system installer.

## Still closed

Section 17 two-host acceptance is `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.
`Runtime::production()` is still refused.
`ReleaseGate::ANP_READY` is false. No ANP transport is started.
Naming the hybrid profile still returns `HybridUnwired`.

## Next gap, in order

1. Persist the connector registry through a real SSDB engine that matches the
   vendored AMF `libssdb` client.
2. Do not open ZERO execution until `arcum-zero` records a PASS.
3. Two independently configured hosts. One machine does not satisfy section 17.

## CP-006 and scoped SDK reconciliation

The CP-006 external client and release evidence applies to its original source revision. The separate scoped SDK branch adds canonical AMF dispatch, fresh disclosure and bounded outbound discovery on provisioned local streams. The merged source requires its own qualification. The production and two-host gates remain open.

A native SSDB connector-registration metadata adapter is available for separately provisioned tables. Runtime registration, live restart and concurrent-write qualification remain open.
