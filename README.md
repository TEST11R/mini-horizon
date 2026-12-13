# Mini Horizon

Native Rust composition runtime for application relays, sessions and
destination authorization. Central Horizon is the optional control plane.
Mini Horizon is the application-native engine.

Checkpoint **CP-012** is a laboratory build. It is not production-approved
and it does not satisfy the full two-host acceptance gate.

## What is real in CP-012

CP-011 remains, plus:

- A central policy version or service revision that is not newer is rejected.
  The loopback API returns that refusal. Revoking a peer removes membership
  and leaves the route. Withdrawing a service drops the digest. The digest
  is still not a grant.
- A relay offer has a generation. An older offer does not replace capacity.
  A newer offer is refused while a reservation is held.
- A finished laboratory stream can be retired. The old stream id stays closed
  and the slot can be used by a new id.
- An agent can leave a group. The audit must accept the record first. Leaving
  does not change capabilities or budget.
- Cancelling or exhausting a job cancels blocked jobs that depend on it.
  A stale heartbeat closes the in-process session record. No socket is opened.
  Workflow execution, ANP transport, and ZERO stay closed.

## What is real in CP-011

CP-010 remains, plus:

- Canonical AMF `WorkflowPlanner` orders a definition. Cycles, writes without
  exact approval, and foreign tenants are rejected by that planner.
  `execute_plan` stays closed. The AMF workflow runtime is not called.
- Relay enrollment rejects a generation that is not newer. A reservation
  stays inside one application. Releasing a unit that was not held does not
  add capacity.
- An agent step spends budget only for a capability the agent already has.
  A full audit does not spend. A resource budget cannot be released past
  what is held.
- A central service advertisement is a digest, not a grant. It is not
  returned when the control link is down.

## What is real in CP-010

CP-009 remains, plus:

- Canonical ANP draft control runs in process. Offer, Select, and an opaque
  proof use `anp-core`. `Ready` is rejected because the identity construction
  is unreviewed. No transport is started. `ANP_READY` stays false. The pins
  are structural, not generated identities.
- Agent group membership is tenant-scoped. It does not add capabilities, and
  a full audit does not insert the member.

## What is real in CP-009

CP-008 remains, plus:

- The `ssdb` process was killed while another client was still inserting.
  After restart the committed nonce stayed denied. A later grant was either
  missing or a complete one-use row. This is not a torn-page test.
  `mh_ssdb::claim()` remains `EngineNotQualified`.
- An in-memory agent audit at capacity refuses the next mutation.
- Connector regressions for empty credentials, bearer rotation, and quota
  before nonce consumption are in the local verify run. They are not a
  second engine qualification.

## Integrated two-host laboratory carrier

The separate CP-008 Shellway branch ran mutually certificate-pinned hybrid QUIC on srv22075 and srv22073, exchanged two inert bidirectional streams, and explicitly rejected classical downgrade and wrong certificates on both sides. Its exact source and evidence are integrated here without claiming canonical ANP, destination execution, or full section 17 acceptance. The combined CP-009 tree has not been rebuilt or verified in this merge.

See [recorded two-host evidence](evidence/CP-008-two-host-shellway.md).

## What is real in CP-008

CP-007 remains, plus:

- `horizon-mcp tls-serve-store` keeps the connector registry and the AMF
  grant in one connection file. The process was killed with SIGKILL after an
  inert `tools/call`. A new process answered `tools/list` and denied the same
  nonce. Cleartext was not accepted. This is one host. The call does not
  execute.
- The `ssdb` process was killed with SIGKILL after `authorize` returned, then
  started again. The nonce was still denied. One inbound client and one
  outbound endpoint saved before the kill were loaded, and the row did not
  contain the raw bearer. `mh_ssdb::claim()` remains `EngineNotQualified`.
  This is not a torn in-flight commit.

## What is real in CP-007

CP-006 remains, plus:

- `mh-quic`, one loopback QUIC connection. The handshake offers only
  `X25519MLKEM768` and `TLS13_AES_256_GCM_SHA384`. QUIC Initial packets use
  AES-128-GCM because RFC 9001 requires that suite; it is not a handshake
  suite. A ping and two bidirectional streams were exchanged. A classical
  X25519 client was rejected. This is not canonical ANP. `ANP_READY` is
  still false. aws-lc contains C and assembly.
- An optional SSDB probe. Set `MH_SSDB_BIN` to the `ssdb` binary. The engine
  stays a separate process. One grant was authorized, denied as a replay, and
  denied again after that process was stopped and started. Two inbound
  clients and two outbound endpoints were saved and loaded after the same
  kind of clean restart. Raw bearer tokens were not stored.
  `mh_ssdb::claim()` remains `EngineNotQualified`. This is not crash recovery.

## What is real in CP-006

CP-005 remains, plus:

- `horizon-mcp`, a separate process. It accepts one hybrid TLS session,
  pins the laboratory certificate, and exchanges MCP. `tools/list` does not
  approve a tool. A bad token and an expired token fail. An approved
  `tools/call` is inert, and the same nonce is then a replay denial.
  Cleartext bytes are not treated as MCP. This is one host.
- `mh-release` signs artifacts with aws-lc ML-DSA-65. A tampered signature
  or a different artifact is rejected. `LaboratoryInstall` writes the bytes
  only after verification and can roll back to the previous artifact.
  Unsigned manifests are still rejected. This is not an OS installer.

## What is real in CP-005

CP-004 remains, plus one loopback hybrid handshake:

- rustls 0.23.46 and aws-lc.
- Server and client offer only `X25519MLKEM768` and `TLS13_AES_256_GCM_SHA384`.
- A client that offers only classical `X25519` is rejected.
- The certificate is a loopback test certificate from `rcgen`. It is not a
  production PKI.
- aws-lc contains C and assembly. Building it needs CMake.
- Naming the hybrid profile in `mh_profile::negotiate` is still `HybridUnwired`.
- Canonical ANP is linked at `d1d754c1` and `ANP_READY` is false, so no ANP
  transport is open.

## What is real in CP-004

CP-003 remains, plus:

- An authenticated sidecar socket on loopback. Embedded and federated modes
  cannot open it. A public bind is refused. The execute opcode is refused.
  This is not the unauthenticated inspection API.
- Peer membership on the central record. Unknown peers and a dropped link
  fail closed. Membership is not authority.
- Explicit refusals for off-box workloads, remote filesystem and command
  effects, Terminal V4 attach, unsigned releases, and a remote MCP listener.
  None of those refusals are a qualified implementation of the missing plane.

## What is real in CP-003

CP-002 remains, plus:

- `mh-mcp`, a connector manager. It is not a second MCP protocol stack.
  `McpGateway` parses `tools/list` and `tools/call`. `DurableGuard` authorizes
  the shaped call. Discovery does not approve a tool. An authorized call is
  inert: no filesystem or command is run.
- Two inbound clients and more than one outbound endpoint can exist together.
  A new endpoint can be registered without a code change. Bearers are not shared.
- Versioned contracts and a profile gate that refuses to downgrade a
  mandatory hybrid profile to laboratory cleartext.
- Session generation fencing, heartbeat priority, backoff, reconnect
  scheduling and quotas.
- A relay registry that denies cross-application forwarding and untrusted
  relay hops, and fails over only inside one application.
- Agent credentials whose workflow tickets cannot add authority.
- A local workload scheduler with generation-fenced leases, idempotency,
  cancellation, a placement budget, and an explicit destination permit.
- Central policy that fails closed when the link is down or the record is stale.
  `horizon-central serve` exposes that behavior on a loopback socket only.
  The inspection API is not authenticated.
- An adapter over canonical AMF (`amf-contracts`, `amf-guard`, `amf-storage`,
  `amf-core`) at `a71d5aa57d01c752aba6074050e9cb1c13415643`.
  `DurableGuard` is called. It is not reimplemented.
- `horizon-peer`, an explicitly permitted cleartext laboratory process.
  Two processes on one host can echo `ping` and then deny the replay.
  One connection can carry two independent logical streams. The stream
  reflector does not execute a workload.
- An ANP inspection record. `anp-core` at `d1d754c1` is linked.
  `ANP_READY` is false. The QUIC adapter is not linked.

## What is not claimed

- Hybrid TLS as a replacement for the laboratory listener or for canonical ANP.
- ML-DSA as a TLS identity. The ML-DSA use here is release-artifact signing only.
- Canonical ANP as a data plane. The linked revision still has `ANP_READY` false.
- Laboratory QUIC as canonical ANP. IPv6, Windows, and macOS were not tested.
- The optional SSDB process as an engine qualification or as crash recovery.
- ZERO isolation, or Terminal V4.
- Full two-host section 17 acceptance, or an OS installer.

`Runtime::production()` returns an error on purpose.

## Build

Rust 1.88 or newer. This checkpoint was compiled with rustc 1.99 on Linux x86_64.

```sh
sh scripts/verify.sh
```

That script runs formatting, Clippy, and the workspace tests on the machine
that invokes it. It does not use GitHub Actions.

Laboratory peer, not a production listener:

```sh
cargo run -p horizon-peer -- laboratory-serve 127.0.0.1:0
cargo run -p horizon-peer -- laboratory-call 127.0.0.1:PORT
cargo run -p horizon-central -- serve 127.0.0.1:9478
```

`horizon-central serve` is a laboratory inspection API. It refuses any bind
that is not loopback. It does not authenticate callers.

The fixture grant is public test data. It has no authority outside that process.

## Layout

| Path | Role |
| --- | --- |
| `crates/mh-contracts` | Names, modes, effect classes |
| `crates/mh-profile` | Profile negotiation. Naming hybrid is not a handshake |
| `crates/mh-hybrid` | rustls/aws-lc hybrid session used by horizon-mcp |
| `crates/mh-session` | Generation, backoff, quotas |
| `crates/mh-relay` | Enrollment and trust policy |
| `crates/mh-agent` | Agent lifecycle |
| `crates/mh-workload` | Local placement and leases |
| `crates/mh-central` | Fresh-policy control records |
| `crates/mh-amf` | AMF adapter |
| `crates/mh-anp` | Linked `anp-core`; release gate is false |
| `crates/mh-zero` | ZERO non-permit |
| `crates/mh-ssdb` | Engine non-claim |
| `crates/mh-sdk` | Composition root |
| `crates/mh-link` | Laboratory TCP fixture and logical streams |
| `crates/mh-mcp` | Multi-MCP connector manager over AMF |
| `crates/mh-sidecar` | Authenticated loopback sidecar |
| `crates/mh-effect` | Remote effect gate, no executor |
| `crates/mh-release` | aws-lc ML-DSA-65 artifacts and laboratory rollback |
| `crates/mh-host` | Host identity classification |
| `crates/mh-product` | Terminal attach refusal, no source import |
| `crates/horizon-peer` | Laboratory cleartext process |
| `crates/horizon-mcp` | External MCP client over hybrid TLS |
| `crates/horizon-central` | Status and loopback inspection process |

See `SOURCE-PROVENANCE.md` and `checkpoints/LATEST.md`.

## Required next capability: multi-MCP connectors (M14)

The owner requires a reusable AMF-backed connector manager, not a single MCP connection. It must support simultaneous independent inbound clients and user-registered outbound MCP servers, dynamic discovery with explicit tool authorization, per-connector credential and session lifecycle, and tenant/application isolation. See M14 in [milestones](registers/milestones.json) for acceptance criteria. CP-009 runs the in-process regressions. It does not close the two-host, ANP, ZERO, or engine gates.


### Explicit ANP application report transport

The linked ANP revision now exposes its bounded draft application sessions through the existing `mh-anp` boundary. The SDK supports result delivery and validation on an already authenticated session. `horizon-peer application-report-serve` and `application-report-fetch` use the same arguments as their configured report counterparts, with the separate application ALPN. Only locally selected, encoded guest reports are served, with an exact empty request and independent pins. Existing report commands remain unchanged. This is not a production execution permit; release gates remain closed. Native build and cross-host operation of this revision are not yet verified.
