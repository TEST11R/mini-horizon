# Latest checkpoint

**CP-012** — 2026-12-10

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-012-test.txt`. That run exited 0. Counting every `passed` total
in the log gives 117 passed and 0 failed, including doc-test harnesses that
ran zero tests. `MH_SSDB_BIN` was unset, so no live engine was claimed.
Earlier evidence stays in `evidence/`. Live SSDB cases run only when
`MH_SSDB_BIN` points at a local `ssdb` binary from `ssdb-grid` `eecb1b9`.
`mh_ssdb::claim()` is still `EngineNotQualified`.

## What changed

Central policy and service revisions that are not strictly newer are rejected.
The loopback inspection API returns 409 and keeps the current route.
`revoke_peer` removes membership without deleting policy. `withdraw_service`
drops a digest. A digest is still not a grant.

Relay offers carry a generation. An equal or older generation does not change
capacity. A newer generation is refused while a hold is outstanding.

`StreamMux::retire` frees a finished laboratory stream. The retired id cannot
be opened again. `AgentDirectory::leave_group` is audited and does not change
capabilities or budget. A full audit leaves the member in place.

Cancelling a job, or exhausting its attempts, cancels blocked dependents.
`claim` skips queue entries that are no longer ready. `LaboratorySession`
closes after a stale heartbeat and does not open a socket.

`execute_plan` stays closed. Off-box dispatch stays `RemoteUnqualified`.

## Still closed

Section 17 two-host acceptance is `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.
`Runtime::production()` is still refused.
`ReleaseGate::ANP_READY` is false. No ANP transport is started.
`anp-transport-quic` is not linked. The `zeroize` 1.9.1 and 1.8.2 pins were
not overridden.
Naming the hybrid profile still returns `HybridUnwired`.
ZERO is not open. Terminal V4 is not imported.
No crash was injected inside an SSDB page write.

## Next gap, in order

1. Do not open ZERO execution until `arcum-zero` records a PASS.
   Inspected HEAD remains `8a64fd0e` and its message says it is not a PASS.
2. Do not open an ANP transport until the upstream release gate is a reviewed
   true and `anp-transport-quic` is deliberately linked. Upstream `55ee28ca`
   still has `ANP_READY` false. The in-process draft exchange is not that
   transport.
3. A crash injected inside an SSDB page write. Killing the process during a
   client insert loop is not a torn-page test.
4. Extend a real two-host carrier through canonical ANP, AMF, and destination
   authority. The inert exchange does not satisfy section 17.

## Previous checkpoint

CP-011 planned AMF workflows without executing them, fenced relay enrollment,
and kept step spend inside existing capabilities. That evidence remains in
`evidence/CP-011-test.txt`.
