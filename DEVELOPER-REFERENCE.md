# Developer reference

Persistent MCP destination shares the existing workflow transport lifecycle: `serve_mcp_until_stopped` accepts exact independently granted MCP calls with current principal/connector authentication, checks the admitted worker generation and existing catalogue, and dispatches through `serve_laboratory_mcp`. Both profiles use one bounded worker admission/drain loop, with no automatic grant minting, replay or alternative executor. The public workflow API remains available. This is an embedding runtime, not a provisioned executable or live service; compile and native MCP execution pending.

Persistent workflow destination: `serve_workflow_until_stopped` owns repeated authenticated pinned ANP application sessions, admits a fresh durable worker generation on each transport, sends that exact session to its independent local grant owner, and processes bounded, already-claimed workflow steps through the existing AMF/SSDB `serve_laboratory_step`. The owner supplies the exact placement, route, caller credential and preapproved grant; no grant is created from remote input. Stop drains the admitted operation, retires the generation and drops the old queue; failure or lost outcome closes without replay. No production gate or standalone executable activation is claimed. Compile and native configured-session tests pending.

Destination provisioning: `configured_application_server` opens the existing protected local ANP identity, verifies exact local and distinct peer pins, loads private TLS and binds the existing bounded application server. SDK consumers can now provision either endpoint without duplicating ANP setup. Binding is not a destination grant, worker admission, execution or production permit. A persistent authorized destination process remains necessary.

Trusted consumer provisioning: `configured_application_client` opens the existing locally sealed ANP identity through a protected passphrase reader, checks the independently configured local and peer pins, loads the existing private TLS directory and builds the bounded application client without connecting. No new transport or execution authority. The SDK re-exports this helper for ordinary application startup. Compile and exact local identity fixture checks pending.

Re-export the existing pinned ANP ApplicationServer from the same SDK application boundary as ApplicationClient and ApplicationServerSession, so independently configured consumers can own a persistent destination listener without duplicating ANP or linking its internals. No new transport, grant or release permission.

Worker admission now checks local registered tenant, Agent kind, credential, budget, control epoch and deadline after independent authentication but before durable generation allocation. The local admission check is repeated after CAS; an intervening revocation cannot admit a connection. No scheduler lock is held during storage or external Auth. The regression exercises stale credential, foreign tenant, invalid control epoch and explicit generation jumps without superseding a valid connection. M14 remains partial; no singleton MCP, execution or production gate changes. Compilation pending for this revision.

Persistent worker reconnect allocation: `WorkerGenerations::claim_next` uses the native compare-put store to allocate a strictly increasing generation from the last persisted value. `WorkerConnection::admit_next` requires an input generation of zero, independently authenticates before allocation, consumes the reserved generation even if local admission fails, and refuses conflicting/uncertain writes without retry. An authenticated restart no longer needs to know its previous counter. The existing native cycle uses this path. No network service startup, grant issuance or production gate change. Focused allocation and worker regressions pending.

Worker transport lifecycle: `WorkerConnection` owns one authenticated and durably claimed connection, keeps no credential bytes, rechecks the stored generation and current liveness before a scheduler operation, requires independent authentication for each heartbeat, and retires its exact local link on denial or explicit shutdown. A superseded connection cannot disconnect a newer generation. Drop is best effort; normal shutdown calls disconnect explicitly. The native application-cycle fixture now uses this connection lifecycle. It does not start a network service, create an authority grant, or qualify production. Compilation and native verification remain pending.

Worker operation custody now requires an independently supplied application-scoped `WorkerGenerations` store. Durable generation is checked before worker authorization and destination grant consumption, and again at workflow/MCP result disclosure boundaries; missing, superseded or unreadable generations fail closed without acquiring the scheduler lock for the store read. The native application-cycle fixture uses `MH_WORKER_GENERATIONS_CONNECTION` and a durable admission claim. Local visible-guest execution checks at start and result collection; it is still operator-only and the production ZERO gate remains closed. No claim of atomic cross-process revocation, production service startup or qualification. Compile and native runtime checks pending.

The laboratory application module re-exports the pinned ANP client and key-provider contract for trusted deployment composition. Reconnection does not authorize a request; each operation still requires current admission and one-use grants.

`mh_sdk::worker::workflow::application::exchange_validated` invokes the supplied response validator before ANP receipt acknowledgement. A rejected response drops the stream and closes the uncertain session; callers remain responsible for their own independent authorization and result verification.

Trusted embeddings can verify an enrolled worker's credential with `AuthenticatedWorkerSession::verify` before acquiring the scheduler lock. Pass the resulting value to `Runtime::connect_authenticated_worker` or `Runtime::authenticated_worker_heartbeat`. Each call requires a fresh value and checks the authority deadline when consumed. Supply the transport-verified session, including its current epoch and generation, and an independent AMF worker authenticator. These methods reuse the existing registration and generation checks. A heartbeat cannot renew past the connection's admission deadline.

For recovery with one active scheduler, open `WorkerGenerations` on an independently provisioned AMF key/value table scoped to the application. Allocate connection generations in the trusted embedding. Use `AuthenticatedWorkerSession::verify_and_claim_generation` before each new connection or reconnect, then hand the proof to `Runtime::connect_authenticated_worker`. The store atomically records a strictly increasing generation per tenant and worker. Authenticate before reserving a generation and use a higher generation after an uncertain write. Worker registration, authorization and in-memory lease creation still use their existing paths. A recorded generation alone cannot restore an active session or lease, and the store does not provide leadership or split-brain fencing.

Rust edition 2021. `unsafe_code` is forbidden. Clippy `all` is denied.
Minimum `rust-version` is 1.88. CP-012 was built with rustc 1.99.0 on Linux x86_64.
`mh-hybrid` needs CMake because `aws-lc-rs` builds aws-lc.

## Public entry points

| Item | Behavior |
| --- | --- |
| `mh_profile::negotiate` | Returns `LaboratoryLoopback` only for an explicit laboratory policy. Mandatory hybrid returns `DowngradeRejected` or `HybridUnwired`. |
| `mh_hybrid::quic_laboratory_configs` | rustls configs for laboratory QUIC. Not ANP. |
| `mh_quic::exchange_ping` | One loopback QUIC ping. Classical client is rejected. |
| `mh_mcp::ConnectorManager::save_registry` | AMF `KvStore` snapshot. Raw bearer tokens are not written. |
| `mh_mcp::ConnectorManager::registry_empty` | True only when no inbound or outbound row is loaded. |
| `horizon-mcp tls-serve-store` | Reloads that snapshot and the grant table. Still inert. Still loopback. |
| `mh_ssdb::claim` | Still `EngineNotQualified`. |
| `horizon-mcp tls-serve` | Loopback hybrid MCP fixture. Public test token. Inert calls. |
| `mh_release::ReleaseSigner` | aws-lc ML-DSA-65. Not a TLS identity. |
| `mh_session::GenerationFence::admit` | Generation `0` is invalid. A lower generation after a higher one is stale. |
| `mh_session::backoff_delay_ms` | 200 ms base, exponential, capped, deterministic jitter. |
| `mh_session::OutboundQueue` | Heartbeats dequeue before data. |
| `mh_relay::RelayFabric::enroll` | Rejects a generation that is not strictly newer. |
| `mh_relay::RelayFabric::reserve` | Takes one unit from the selected offer. Release without a hold adds nothing. |
| `mh_agent::AgentDirectory::authorize_step` | Spends only an existing capability. A full audit does not spend. |
| `mh_workload::ResourceBudget::release` | Returns only units that are currently held. |
| `mh_central::ControlPlane::publish_service` | Stores a 64-hex digest. Not a grant. Down link returns nothing. |
| `mh_amf::workflow::plan_workflow` | `WorkflowPlanner::plan`. Not a run. |
| `mh_amf::workflow::execute_plan` | Always `ExecutionRefusal::Closed`. |
| `mh_relay::RelayFabric::select` | Fails over inside one application. Never returns another application's offer. |
| `mh_central::listen` | Refuses a non-loopback bind. |
| `mh_agent::AgentDirectory::effective_capabilities` | Intersection of agent capabilities and the ticket. |
| `mh_workload::Scheduler` | Priority queue, dependency unblock, lease generation, idempotency conflict. |
| `mh_central::ControlPlane::fresh_policy` | Requires `link_up` and an unexpired fetch time. |
| `mh_amf::LaboratoryGuard::memory` | `DurableGuard::from_store(MemoryKvStore)`. Not SSDB. |
| `mh_amf::LaboratoryGuard::open_ssdb` | Pass-through to AMF. Missing file is an error. |
| `mh_anp::exchange_until_unreviewed_proof` | Canonical Offer/Select in process. `Ready` closes the exchange. No socket. |
| `mh_anp::open_data_plane` | Always `TransportClosed`. `ANP_READY` is not a switch that opens it. |
| `mh_anp::inspection` | Reads linked `ReleaseGate::ANP_READY`. It is false. No transport is started. |
| `mh_agent::AgentDirectory::join_group` | Tenant-scoped. Full audit does not insert. Capabilities are unchanged. |
| `mh_sdk::Runtime::production` | Always `Err(NotQualified)` in this checkpoint. |
| `mh_sdk::Runtime::two_host_accepted` | Always false. |
| `mh_sidecar::admission` | Sidecar mode and a loopback address, or an error. |
| `mh_effect::authorize` | Never executes. All-open flags return `ExecutorAbsent`. |
| `mh_release::verify` | Rejects unsigned and unwired algorithms. |
| `mh_host::satisfies_section_17` | Always false. |
| `mh_product::attach` | Terminal V4 is not imported. |
| `mh_mcp::bind_remote_mcp` | Always `AuthenticatedTlsRequired`. |
| `mh_zero::admit` | Denies compute, filesystem, and command. |
| `mh_link::laboratory_call` | Cleartext length-prefixed frames. Two second read timeout. |
| `horizon-peer laboratory-serve` | Installs one public fixture grant and prints `listening <addr>`. |

## Laboratory frame tags

| Tag | Frame |
| --- | --- |
| 1 | Hello |
| 2 | HelloOk |
| 3 | HelloReject |
| 4 | Heartbeat |
| 5 | Invoke |
| 6 | Result |

Result code `0` is the echo payload. Code `9` is AMF replay. Code `1` on
`HelloReject` means the peer required hybrid key establishment, which this
transport cannot offer.

## AMF types used, not copied

- `amf_contracts::InvocationScope`
- `amf_contracts::stream::StreamReceiver`
- `amf_guard::DurableGuard::{insert_grant, authorize, revoke, open_ssdb, from_store}`
- `amf_storage::MemoryKvStore`
- `amf_core::ServiceCatalogue`

## Verify

```sh
sh scripts/verify.sh
```

The laboratory installer verifies the signature before reserving a staging directory and writing the candidate. It synchronizes candidate bytes before publishing with a rename. Apply and rollback reserve the same staging directory, and an interrupted run leaving that directory behind blocks subsequent writes. The lab root is operator-owned. Production installation and crash recovery remain pending.

The `mh_ssdb::connector_registry` adapter stores registration metadata through canonical AMF SSDB against a provisioned table. Keys include the application, tenant and connector. Updates require the exact prior revision and compare the original row bytes atomically. The caller supplies authorization separately. Records carry no bearer secret, executable approval or active session. The SDK still uses its existing in-memory directory, and native persistence qualification remains open.

Embeddings can wrap the trusted token-to-revision binding in `RegisteredCredentialAuthority`. The wrapper requires a current enabled inbound registration in the exact application and tenant, with the same credential revision as the verified token binding. The stored registration can deny an otherwise authenticated request. Existing SDK directory and Guard checks still apply. The live SSDB composition remains queued for qualification.
