# Latest checkpoint

**CP-011** — 2026-12-10

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-011-test.txt`. That run exited 0. Counting every `passed` total
in the log gives 109 passed and 0 failed, including doc-test harnesses that
ran zero tests. `MH_SSDB_BIN` was unset, so no live engine was claimed.
Earlier evidence stays in `evidence/`. Live SSDB cases run only when
`MH_SSDB_BIN` points at a local `ssdb` binary from `ssdb-grid` `eecb1b9`.
`mh_ssdb::claim()` is still `EngineNotQualified`.

## What changed

`mh-amf` calls canonical `WorkflowPlanner::plan`. `execute_plan` does not
call `workflow_runtime` or `workflow_dispatch`. Relay enrollment rejects a
generation that is not newer. `reserve` / `release` move one unit inside one
application and a release without a hold does not add capacity. Agent step
authorization spends only an existing capability, and a full audit does not
spend. `ResourceBudget::release` cannot return more than is held.
A central service advertisement is a digest. It is not a grant, and a down
link does not return it.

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

CP-010 stopped canonical draft control before an unreviewed `Ready` and kept
the zeroize conflict unresolved. That evidence remains in
`evidence/CP-010-test.txt`.
