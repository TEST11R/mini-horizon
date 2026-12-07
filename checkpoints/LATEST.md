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

## Owner-requested requirement — M14 (2026-12-07)

**Multi-MCP Connector Manager is mandatory.** See M14 in `registers/milestones.json`. Mini Horizon must compose the canonical AMF gateway and support many independent inbound clients and outbound MCP servers per application/tenant, including newly registered conforming endpoints that are not hardcoded. No singleton connector, shared bearer, or discovery-as-authorization. Terminal owns Ship policy and UI; Mini Horizon owns reusable connector lifecycle and SDK, and AMF owns guarded MCP dispatch.

Prioritize M14 gateway/registry work alongside M05 and M07 because independent development access is urgent. Start with local concurrent connector and denial tests, then authenticated remote MCP acceptance and live SSDB. Remote file/command capability still requires qualified ANP, ZERO, destination Guard and exact application authority; do not expose the cleartext laboratory listener or bypass any existing gate. The earlier dependency order for production qualification remains in force.

Next developer: acknowledge M14 in the next checkpoint, report implemented versus open subrequirements and attach actual test evidence. This is a requirements-only update: CP-002 evidence, qualification flags and two-host acceptance remain unchanged.
