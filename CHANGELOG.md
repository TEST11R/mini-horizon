# Changelog

- Persistent MCP destination shares the existing workflow transport lifecycle: `serve_mcp_until_stopped` accepts exact independently granted MCP calls with current principal/connector authentication, checks the admitted worker generation and existing catalogue, and dispatches through `serve_laboratory_mcp`. Both profiles use one bounded worker admission/drain loop, with no automatic grant minting, replay or alternative executor. The public workflow API remains available. This is an embedding runtime, not a provisioned executable or live service; compile and native MCP execution pending.

- Persistent workflow destination: `serve_workflow_until_stopped` owns repeated authenticated pinned ANP application sessions, admits a fresh durable worker generation on each transport, sends that exact session to its independent local grant owner, and processes bounded, already-claimed workflow steps through the existing AMF/SSDB `serve_laboratory_step`. The owner supplies the exact placement, route, caller credential and preapproved grant; no grant is created from remote input. Stop drains the admitted operation, retires the generation and drops the old queue; failure or lost outcome closes without replay. No production gate or standalone executable activation is claimed. Compile and native configured-session tests pending.

- Destination provisioning: `configured_application_server` opens the existing protected local ANP identity, verifies exact local and distinct peer pins, loads private TLS and binds the existing bounded application server. SDK consumers can now provision either endpoint without duplicating ANP setup. Binding is not a destination grant, worker admission, execution or production permit. A persistent authorized destination process remains necessary.

- Trusted consumer provisioning: `configured_application_client` opens the existing locally sealed ANP identity through a protected passphrase reader, checks the independently configured local and peer pins, loads the existing private TLS directory and builds the bounded application client without connecting. No new transport or execution authority. The SDK re-exports this helper for ordinary application startup. Compile and exact local identity fixture checks pending.

- Re-export the existing pinned ANP ApplicationServer from the same SDK application boundary as ApplicationClient and ApplicationServerSession, so independently configured consumers can own a persistent destination listener without duplicating ANP or linking its internals. No new transport, grant or release permission.

- Worker admission now checks local registered tenant, Agent kind, credential, budget, control epoch and deadline after independent authentication but before durable generation allocation. The local admission check is repeated after CAS; an intervening revocation cannot admit a connection. No scheduler lock is held during storage or external Auth. The regression exercises stale credential, foreign tenant, invalid control epoch and explicit generation jumps without superseding a valid connection. M14 remains partial; no singleton MCP, execution or production gate changes. Compilation pending for this revision.

- Persistent worker reconnect allocation: `WorkerGenerations::claim_next` uses the native compare-put store to allocate a strictly increasing generation from the last persisted value. `WorkerConnection::admit_next` requires an input generation of zero, independently authenticates before allocation, consumes the reserved generation even if local admission fails, and refuses conflicting/uncertain writes without retry. An authenticated restart no longer needs to know its previous counter. The existing native cycle uses this path. No network service startup, grant issuance or production gate change. Focused allocation and worker regressions pending.

- Worker transport lifecycle: `WorkerConnection` owns one authenticated and durably claimed connection, keeps no credential bytes, rechecks the stored generation and current liveness before a scheduler operation, requires independent authentication for each heartbeat, and retires its exact local link on denial or explicit shutdown. A superseded connection cannot disconnect a newer generation. Drop is best effort; normal shutdown calls disconnect explicitly. The native application-cycle fixture now uses this connection lifecycle. It does not start a network service, create an authority grant, or qualify production. Compilation and native verification remain pending.

- Worker operation custody now requires an independently supplied application-scoped `WorkerGenerations` store. Durable generation is checked before worker authorization and destination grant consumption, and again at workflow/MCP result disclosure boundaries; missing, superseded or unreadable generations fail closed without acquiring the scheduler lock for the store read. The native application-cycle fixture uses `MH_WORKER_GENERATIONS_CONNECTION` and a durable admission claim. Local visible-guest execution checks at start and result collection; it is still operator-only and the production ZERO gate remains closed. No claim of atomic cross-process revocation, production service startup or qualification. Compile and native runtime checks pending.

## Unreleased

- Add an opt-in SSDB-backed worker connection generation fence for recovery with one active scheduler.

- Add authenticated worker connection and heartbeat entry points for trusted SDK embeddings. Current enrollment and generation checks still apply.

- Add atomic, signed laboratory release selection with an explicit expected revision and rollback to a retained slot.

- Expose the existing pinned laboratory application client to trusted runtime composition.

- Allow laboratory application callers to validate responses before transport receipt acknowledgement.

- Align the pinned ANP and AMF dependencies on zeroize 1.9.1 and use Quinn
  0.11.12 for the combined compatibility regression. The ANP adapter is
  linked by the test target only. The runtime release gate stays closed.

## CP-012 — 2026-12-10

### Added

- `ControlPlane::publish_policy` rejects version 0 and any version that is
  not strictly newer. The loopback inspection API returns 409 for that case
  and keeps the current route. `publish_service` rejects a revision that is
  not newer. `revoke_peer` removes membership without deleting policy.
  `withdraw_service` drops a digest. An advertisement is still not a grant.
- `RelayFabric::offer` records a generation. An equal or older generation
  does not change capacity. A newer generation is refused while a hold is
  outstanding.
- `StreamMux::retire` frees a finished laboratory stream. The retired id
  cannot be opened again.
- `AgentDirectory::leave_group` is audited. A full audit leaves the member
  in place. Leaving does not change capabilities or budget.
- `Scheduler::cancel` and an exhausted `fail` cancel blocked dependents.
  `claim` skips queue entries that are no longer ready.
- `LaboratorySession` closes after a stale heartbeat. It does not open a
  socket.

### Not included

- ZERO execution, an ANP transport, two hosts, Terminal V4, a crash injected
  inside an SSDB page, an OS installer. `Runtime::production()` stays refused.
  `ANP_READY` stays false. The `zeroize` 1.9.1 / 1.8.2 pin conflict is not
  overridden.

## CP-011 — 2026-12-10

### Added

- `mh-amf::workflow::plan_workflow` calls canonical AMF `WorkflowPlanner`.
  A successful plan is not a run. `execute_plan` returns `Closed` and does
  not call the AMF workflow runtime or dispatch adapter.
- `RelayFabric::enroll` rejects a generation that is not strictly newer.
- `RelayFabric::reserve` and `release` consume one unit inside one
  application. A release without a hold does not add capacity.
- `AgentDirectory::authorize_step` spends a budget only when the operation
  is already a capability and the audit accepts the record. A full audit
  leaves the budget unchanged.
- `ResourceBudget::release` refuses to grow past the original ceiling.
- `ControlPlane::publish_service` stores a digest advertisement. It is not
  a grant. A down link does not return it.

### Not included

- ZERO execution, an ANP transport, two hosts, Terminal V4, a crash injected
  inside an SSDB page, an OS installer. `Runtime::production()` stays refused.
  `ANP_READY` stays false. The `zeroize` 1.9.1 / 1.8.2 pin conflict is not
  overridden.

## CP-010 — 2026-12-10

### Added

- `mh-anp` drives canonical `PreAuthNegotiation` in process. Offer and Select
  carry structural construction-2 pins. `Ready` before a reviewed proof closes
  the exchange. No socket is opened. `ANP_READY` stays false.
- `AgentDirectory::join_group` is tenant-scoped and audited. A full audit does
  not insert the member. Membership does not add capabilities.
- `Prepared::ToolCall` stores the inert call in a `Box` so the enum is not a
  large variant. Behavior is unchanged.

### Not included

- ZERO execution, an ANP transport, two hosts, Terminal V4, a crash injected
  inside an SSDB page, an OS installer. `Runtime::production()` stays refused.

## CP-009 — 2026-12-08

### Added

- While a client was still inside an insert loop, the `ssdb` process was
  killed. After restart the already-authorized nonce stayed denied. Each
  later grant was either absent or a complete one-use row. Not a torn page.
  The engine is not qualified.
- `AgentDirectory::with_audit_capacity` refuses the next register or revoke
  when the in-memory audit is full and does not apply that mutation.
- The connector regressions added after CP-008 (empty credential, bearer
  rotation, quota before nonce consumption) are included in the local verify
  run. They stay in-process.

### Not included

- ZERO execution, canonical ANP transport, two hosts, Terminal V4, a crash
  injected inside an SSDB page, an OS installer.
  `Runtime::production()` stays refused.

## CP-008 — 2026-12-08

### Added

- `horizon-mcp tls-serve-store`: the registry and the AMF grant live in one
  SSDB connection file. The process was killed after an inert `tools/call`.
  A new process listed tools and denied that nonce. Cleartext is not
  accepted. One host. Calls stay inert.
- SIGKILL of the `ssdb` process after `authorize` returned. The nonce was
  still denied. One connector snapshot written before the kill was loaded
  without the raw bearer. Not a torn write. The engine is not qualified.
  `Runtime::production()` stays refused.

### Not included

- ZERO execution, canonical ANP transport, two hosts, Terminal V4, a kill
  during an in-flight commit, an OS installer.

## CP-007 — 2026-12-08

### Added

- `mh-quic`: one loopback QUIC connection. Handshake is `X25519MLKEM768` and
  AES-256-GCM. QUIC Initial packets use AES-128-GCM only because RFC 9001
  requires it. A classical X25519 client is rejected. Two bidirectional
  streams stay independent. Not canonical ANP.
- Optional live SSDB probe. With `MH_SSDB_BIN` set, one separate `ssdb`
  process stores one AMF grant and a connector snapshot. A clean stop and
  start still denies the consumed nonce and reloads two inbound clients and
  two outbound endpoints. Raw tokens are not stored. The engine is not
  qualified. `Runtime::production()` stays refused.

### Not included

- ZERO execution, canonical ANP transport, two hosts, Terminal V4, crash
  recovery, an OS installer.

## CP-006 — 2026-12-08

### Added

- `horizon-mcp`: separate-process MCP over the hybrid TLS session. Discovery,
  bad token, expired token, inert call, and replay were exercised. Cleartext
  is not accepted. One host. The call does not execute.
- `mh-release`: aws-lc ML-DSA-65 artifact signatures, verified install, and
  rollback. Unsigned manifests stay rejected. Not an OS installer.

### Not included

- Live SSDB, ZERO execution, canonical ANP transport, two hosts, Terminal V4.

## CP-005 — 2026-12-07

### Added

- `mh-hybrid`: one-host rustls 0.23.46 / aws-lc handshake restricted to
  `X25519MLKEM768` and `TLS13_AES_256_GCM_SHA384`. A classical X25519 client
  is rejected. aws-lc is not pure Rust. This is not canonical ANP and does
  not open `Runtime::production()`.
- `mh-anp` links `anp-core` at `d1d754c1` and reads `ReleaseGate::ANP_READY`.
  The constant is false. No ANP transport is started.

### Not included

- QUIC, live SSDB, ZERO execution, authenticated remote MCP, Terminal
  behavior, two-host acceptance, ML-DSA, a signed release.

## CP-004 — 2026-12-07

### Added

- Authenticated loopback sidecar, separate from the inspection API.
- Remote effect gate that does not execute filesystem or command work.
- ZERO admission denials for compute, filesystem, and command.
- Peer membership that fails closed without a fresh central link.
- Off-box workload refusal.
- Terminal V4 attach refusal without importing Terminal source.
- Release verifier that rejects unsigned and unwired signatures. Rollback
  applies no bytes.
- Host-id classifier that does not satisfy the two-host gate.
- Remote MCP bind refusal. A claimed TLS flag does not open a socket.

### Not included

- Hybrid handshake, canonical ANP link, QUIC, live SSDB, ZERO execution,
  authenticated remote MCP, Terminal behavior, two-host acceptance, a signed
  release.

## CP-003 — 2026-12-07

### Added

- `mh-mcp`: multi-connector manager over the canonical AMF MCP gateway and
  `DurableGuard`. Multiple inbound clients and outbound endpoints, runtime
  registration, independent bearers, ceilings, quotas, approval separate from
  discovery, and inert authorized tool calls.

### Not included

- Authenticated TLS MCP, live SSDB connector persistence, external client
  acceptance, hybrid handshake, QUIC, ZERO, Terminal V4, multi-host acceptance,
  signed releases.

## CP-002 — 2026-12-07

Laboratory increment on CP-001. Not production-approved. Two-host acceptance
remains unsatisfied.

### Added

- Logical stream multiplexer on the laboratory TCP connection, with credit,
  half-close and reset. A reflector echoes bytes. It does not execute them.
- Relay selection that fails over inside one application and will not select
  another application's offer.
- Loopback-only Central Horizon inspection HTTP. Dropping the policy link
  fails closed. A non-loopback bind is refused. The API is not authenticated.
- Reconnect delay schedule and a workload placement budget.
- ANP inspection record: upstream QUIC adapter exists, `ANP_READY` is false,
  and this workspace does not link `anp-core` because it requires aws-lc.

### Not included

- Hybrid handshake, QUIC, live SSDB, ZERO, Terminal V4, multi-host acceptance,
  signed releases.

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
