# Latest checkpoint

**CP-010** — 2026-12-10

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-010-test.txt`. Earlier evidence stays in `evidence/`.
Live SSDB cases run only when `MH_SSDB_BIN` points at a local `ssdb` binary
from `ssdb-grid` `eecb1b9`. Without that variable those tests do not claim a
live engine. `mh_ssdb::claim()` is still `EngineNotQualified`.

## Canonical draft control, in process

`mh-anp` now calls `anp-core` `PreAuthNegotiation`, framing, the
construction-2 pin, and the suite denylist. Offer and Select exchange two
distinct structural pins. An opaque identity-proof frame is accepted by the
state machine only as bytes. `Ready` is then rejected with the upstream
`IdentityBindingPending` error and the exchange closes. Mini Horizon does not
call `accept_verified_proof`. The pins are length-correct inputs to the
upstream pin function. They are not generated identities.

`open_data_plane` still returns `TransportClosed`. `anp-transport-quic` is
not linked. `ReleaseGate::ANP_READY` is still false. This is not a session
and not a second host.

Upstream `55ee28ca5f` was tested separately: 53 library tests passed on
srv-23447. Embedding that transport into this workspace was refused by Cargo
because `anp-transport-quic` pins `zeroize` 1.9.1 and AMF's vendored libssdb
pins `zeroize` 1.8.2. CP-010 does not override either pin and does not add
the transport dependency. See
`evidence/CP-009-anp-pinned-control-resolution.md`.

## Agent groups

`join_group` is tenant-scoped. An unknown agent, a revoked agent, a foreign
tenant, an invalid name, or a full audit does not insert a member. Active
membership omits revoked agents. The capability set is unchanged.

## Still closed

Section 17 two-host acceptance is `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.
`Runtime::production()` is still refused.
`ReleaseGate::ANP_READY` is false. No ANP transport is started.
Naming the hybrid profile still returns `HybridUnwired`.
ZERO is not open. Terminal V4 is not imported.
No crash was injected inside an SSDB page write.

## Next gap, in order

1. Do not open ZERO execution until `arcum-zero` records a PASS.
2. Do not open an ANP transport until the upstream release gate is a reviewed
   true and `anp-transport-quic` is deliberately linked. The in-process draft
   exchange is not that transport.
3. A crash injected inside an SSDB page write. Killing the process during a
   client insert loop is not a torn-page test.
4. Extend a real two-host carrier through canonical ANP, AMF, and destination
   authority. The inert exchange does not satisfy section 17.

## Previous checkpoint

CP-009 killed `ssdb` during an insert loop and bounded the in-memory agent
audit. That evidence remains in `evidence/CP-009-test.txt`. It is not a torn
page and not an engine qualification.
