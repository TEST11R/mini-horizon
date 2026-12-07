# Latest checkpoint

**CP-002** — 2026-12-07

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run recorded for this
checkpoint is `evidence/CP-002-test.txt` after that command finishes.

Still true from CP-001: single-host process pair echoes `ping`, then result
code 9 on replay. Hybrid-required hello is rejected.

New in this checkpoint, all in-process or on `127.0.0.1`:

- Two logical streams on one laboratory TCP connection.
- Relay failover that stays inside one application.
- Loopback inspection API: fresh policy, then denial after the link drops.
- Non-loopback bind refused.

## Milestone rollup

See `registers/milestones.json`. Nothing there has `qualified: true`.
Section 17 two-host acceptance is `registers/acceptance.json` `"satisfied": false`.

## Next gap, in order

1. Link canonical ANP only behind its release gate. `anp-core` at `d1d754c1`
   depends on `aws-lc-rs` (`ANP_READY` is false). Do not invent a second ANP
   or a homemade hybrid handshake.
2. Wire reviewed rustls/aws-lc `X25519MLKEM768` where a C toolchain can build
   it. Keep laboratory cleartext refused when hybrid is mandatory.
3. Run `DurableGuard::open_ssdb` against a real engine. Do not add another database.
4. Only then attempt two independently configured hosts.
