# Latest checkpoint

**CP-008** — 2026-12-08

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-008-test.txt`. Earlier evidence stays in `evidence/`.
The live SSDB cases ran only because `MH_SSDB_BIN` pointed at a local `ssdb`
binary from `ssdb-grid` `eecb1b9`. Without that variable those tests do not
claim a live engine.

## Process kill after a returned call

`tls-serve-store` loads the connector registry and the AMF grant table from
one connection file. A process was killed with SIGKILL after an inert
`tools/call` returned. A new process on that same file still answered
`tools/list` and denied the same nonce. Cleartext was not accepted. This is
one host. Tool calls stay inert.

Separately, after `authorize` returned, the `ssdb` process itself was killed
with SIGKILL and started again. The nonce stayed denied. One inbound client
and one outbound endpoint written before that kill were loaded. The stored
row did not contain the raw bearer. `mh_ssdb::claim()` is still
`EngineNotQualified`. No torn in-flight commit was attempted.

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
3. A kill during an in-flight SSDB commit. Killing a process after the call
   has returned is not a torn-write test, and it is not an engine qualification.

## Unqualified M14 source candidate

Post-CP-008 M14 source candidate: registration validates identity and rejects empty credentials before changing the bearer index. `rotate_inbound_bearer` replaces a connector secret and advances its credential version without widening expiry, quota or ceiling; the existing version-only fence remains compatibility. Exhausted local quota refuses tool calls before consuming an AMF nonce. Added three Rust regressions, including digest-only snapshot/reload of the replaced credential. These tests and formatting/Clippy have not run; this is not a new qualified checkpoint, live engine result, cross-application guard qualification, or production activation. No ANP, ZERO, SSDB or two-host gate change.
