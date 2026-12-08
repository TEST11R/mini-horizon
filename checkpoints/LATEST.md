# Latest checkpoint

**CP-009** — 2026-12-08

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-009-test.txt`. Earlier evidence stays in `evidence/`.
Live SSDB cases run only when `MH_SSDB_BIN` points at a local `ssdb` binary
from `ssdb-grid` `eecb1b9`. Without that variable those tests do not claim a
live engine. `mh_ssdb::claim()` is still `EngineNotQualified`.

## In-flight insert batch

CP-008 killed `ssdb` only after `authorize` had returned. CP-009 starts a
second client that is still inside an insert loop, then sends SIGKILL before
that loop returns. After a new process starts, the already-authorized nonce
stays denied. Each later grant either stays invisible or authorizes once and
then denies replay. No partial row was observed on this run. This is not a
torn-page injection, not a conflict suite, and not an engine qualification.

## Agent audit capacity

`AgentDirectory::with_audit_capacity` refuses the next register or revoke when
the audit vec is full, and does not apply that mutation. The default cap is
4096 events. This is process memory, not an SSDB audit qualification.

## M14 source that CP-008 had not executed

Registration rejects an empty credential before the bearer index changes.
`rotate_inbound_bearer` replaces one connector secret and advances its
credential version without widening expiry, quota, or ceiling. A spent local
quota refuses the tool call before an AMF nonce is consumed. CP-009 runs those
regressions in `sh scripts/verify.sh`. They are in-process. They do not
qualify a live engine, cross-application guard, ANP, ZERO, or two hosts.

## Integrated independent-host laboratory carrier

The separate CP-008 Shellway branch ran mutually certificate-pinned hybrid QUIC on srv22075 and srv22073, exchanged two inert bidirectional streams, and explicitly rejected classical downgrade and wrong certificates on both sides. Its exact source and evidence are integrated here without claiming canonical ANP, destination execution, or full section 17 acceptance. The combined CP-009 tree has not been rebuilt or verified in this merge.

Evidence: [CP-008-two-host-shellway.md](../evidence/CP-008-two-host-shellway.md).

## Still closed

Section 17 two-host acceptance is `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.
`Runtime::production()` is still refused.
`ReleaseGate::ANP_READY` is false. No ANP transport is started.
Naming the hybrid profile still returns `HybridUnwired`.
ZERO is not open. Terminal V4 is not imported.

## Next gap, in order

1. Do not open ZERO execution until `arcum-zero` records a PASS.
2. Extend the demonstrated two-host laboratory carrier through the canonical ANP, AMF and destination authority path. The inert exchange does not satisfy section 17.
3. A crash injected inside an SSDB page write. Killing the process during a
   client insert loop is not a torn-page test.

The unified development branch also carries the scoped SDK registration and fresh disclosure changes. The prior two-host carrier and SSDB evidence applies to its original fixtures. Terminal authority and destination operation coverage remain separate acceptance work.
