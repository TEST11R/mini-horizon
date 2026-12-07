# Changelog

## CP-001 — 2026-12-07

Laboratory composition runtime. Not production-approved.

### Added

- Workspace crates for contracts, profile negotiation, sessions, relays,
  agents, workloads, central policy, and the AMF / ANP / ZERO / SSDB boundaries.
- Git dependencies on canonical AMF crates at
  `a71d5aa57d01c752aba6074050e9cb1c13415643`.
- Laboratory TCP peer (`horizon-peer`) with an explicit non-production permit.
- Single-host two-process echo and replay test.
- Milestone and acceptance registers that fail a test if they claim qualification.

### Not included

- Hybrid handshake, QUIC, live SSDB, ZERO, Terminal V4, multi-host acceptance,
  signed releases.
