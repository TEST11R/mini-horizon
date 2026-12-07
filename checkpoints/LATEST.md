# Latest checkpoint

**CP-003** — 2026-12-07

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-003-test.txt`. CP-002 evidence remains in `evidence/CP-002-test.txt`.

## M14

`mh-mcp` composes `amf_core::mcp_gateway::McpGateway` and AMF `DurableGuard`.

Tested in process:

- Two inbound clients and two outbound endpoints at once.
- A previously unknown endpoint registered at runtime.
- Shared bearer rejected.
- `tools/list` does not approve a tool.
- An approved `tools/call` is inert until Guard accepts it, then replay is denied.
- One client's revocation, rotation, cancellation, ceiling, and quota do not
  widen another client.

Not tested and not claimed: authenticated TLS, an external MCP client, live
SSDB persistence, ANP, ZERO, or filesystem/command execution.

## Still closed

Section 17 two-host acceptance is `registers/acceptance.json` `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.

## Next gap, in order

1. Link canonical ANP only behind its release gate. `anp-core` at `d1d754c1`
   depends on `aws-lc-rs` (`ANP_READY` is false).
2. Wire reviewed rustls/aws-lc `X25519MLKEM768` where a C toolchain can build
   it.
3. Persist the connector registry through a real SSDB engine.
4. Only then attempt two independently configured hosts and an external MCP client.
