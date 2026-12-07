# Latest checkpoint

**CP-004** — 2026-12-07

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-004-test.txt` after that script is run. CP-003 evidence remains
in `evidence/CP-003-test.txt`.

## What this checkpoint adds

- `mh-sidecar`: authenticated loopback socket for sidecar mode only. It is
  not the inspection API. A bad token is rejected. An execute opcode is refused.
  Status does not report qualification.
- `mh-effect`: filesystem, command, and inspect stay closed. Setting every
  gate flag still returns `ExecutorAbsent`.
- `mh-zero::admit` denies compute, filesystem, and command. `arcum-zero` is
  not imported.
- `mh-central` peer membership fails closed for an unknown host and when the
  link is down.
- `mh-workload::dispatch_off_box` stays `RemoteUnqualified`.
- `mh-product::attach(TerminalV4)` refuses. No Terminal source is imported.
- `mh-release` rejects unsigned manifests and the unwired ML-DSA-65 name.
  Rollback applies no bytes.
- `mh-host::satisfies_section_17` is false even for distinct host ids.
- `mh-mcp::bind_remote_mcp` refuses a claimed TLS flag. No cleartext MCP
  listener was added.

## Still closed

Section 17 two-host acceptance is `registers/acceptance.json` `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.
`Runtime::production()` is still refused.

## Next gap, in order

1. Link canonical ANP only behind its release gate. `anp-core` at `d1d754c1`
   depends on `aws-lc-rs` (`ANP_READY` is false). A local CMake binary is
   present; the crate is still not linked.
2. Wire reviewed rustls/aws-lc `X25519MLKEM768` where that build succeeds.
   Do not treat a profile name as a handshake.
3. Persist the connector registry through a real SSDB engine.
4. Only then attempt two independently configured hosts and an external MCP client.
