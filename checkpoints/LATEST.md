# Latest checkpoint

**CP-007** — 2026-12-08

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-007-test.txt`. Earlier evidence stays in `evidence/`.
The live SSDB cases ran only because `MH_SSDB_BIN` pointed at a local `ssdb`
binary from `ssdb-grid` `eecb1b9`. Without that variable those tests do not
claim a live engine.

## Laboratory QUIC

`mh-quic` opened one loopback connection. The handshake provider is the same
rustls 0.23.46 / aws-lc profile as `mh-hybrid`: `X25519MLKEM768` and
`TLS13_AES_256_GCM_SHA384` only. QUIC Initial packets used AES-128-GCM because
RFC 9001 requires that suite. It was not offered for the handshake. A ping and
two bidirectional streams stayed on their own streams. A classical X25519
client was rejected. This is not canonical ANP. `ANP_READY` stays false.

## One SSDB process

A separate `ssdb` process accepted one AMF grant, one authorize, and a replay
denial. After a clean stop and start, that same nonce was still denied. A
second table stored two inbound clients and two outbound endpoints. A new
`ConnectorManager` loaded them only after the engine process had been stopped
and started again. Raw bearer tokens were not written. The enrollment used a
wide row range and a larger wake budget so AMF's random row identifiers and
per-call wakes were allowed. `mh_ssdb::claim()` is still
`EngineNotQualified`. No crash recovery was run.

## Still closed

Section 17 two-host acceptance is `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.
`Runtime::production()` is still refused.
`ReleaseGate::ANP_READY` is false. No ANP transport is started.
Naming the hybrid profile still returns `HybridUnwired`.
ZERO is not open. Terminal V4 is not imported.

## Next gap, in order

1. Do not open ZERO execution until `arcum-zero` records a PASS.
2. Two independently configured hosts. One machine does not satisfy section 17.
3. SSDB crash recovery. A clean stop and start kept one consumed nonce and one
   connector snapshot. That is not a crash, and it is not an engine qualification.
