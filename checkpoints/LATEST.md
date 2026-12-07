# Latest checkpoint

**CP-001** — 2026-12-07

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run recorded for this
checkpoint is `evidence/CP-001-test.txt`.

Single-host process pair: `horizon-peer` laboratory echo of `ping`, then
result code 9 on replay. Hybrid-required hello is rejected.

## Milestone rollup

See `registers/milestones.json`. Nothing there has `qualified: true`.
Section 17 two-host acceptance is `registers/acceptance.json` `"satisfied": false`.

## Next gap, in order

1. Re-audit canonical ANP at a commit where a persistent authenticated
   application stream exists, then adapt it. Do not invent a second ANP.
2. Wire reviewed rustls/aws-lc hybrid key establishment behind the existing
   profile gate. Keep laboratory cleartext refused when hybrid is mandatory.
3. Run `DurableGuard::open_ssdb` against a real engine. Do not add another database.
4. Only then attempt two independently configured hosts.
