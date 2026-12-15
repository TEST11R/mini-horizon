# Latest checkpoint

Recovered exact e5919a1a509e692aa2eb3453adecdefec09ad55d focused native worker regression: exit 0, 13 passed, zero failed, five ignored (durable native SSDB/ANP and KVM fixtures). The shared workflow/MCP runtime and test targets compile. Current-source optimized build launched as job_6d99141eb218; no observed completion yet. The current runtime still needs concrete executable activation and real Auth/AMF owner integration. Arcum Auth native-authority integration 2beb6c9 exposes credential kind, sender constraint, principal class/grade, tenant, principal, scopes, expiry and audience, but canonical AMF verifier requires additional verified claims including issued-at and token identity, and exact router/caller binding. Do not synthesize missing claims. Prior denied native fixtures remain blocked.

Verified on srv22075: persistent workflow source c1f8e0f and shared persistent workflow/MCP source e5919a1 both passed locked offline SDK compilation including test targets (exit 0). The four existing Mini Horizon release binaries built from 3fb5ec0 (exit 0) and their SHA-256 inventory was generated. Those executables do not activate the newer persistent runtime. Focused worker regression at e5919a1 started as job_b3b9201f13e0; exit not yet observed. Native fixture execution and operational external Auth/AMF owner provisioning remain unverified. Do not package the older binaries as the finished persistent application.

Persistent MCP destination shares the existing workflow transport lifecycle: `serve_mcp_until_stopped` accepts exact independently granted MCP calls with current principal/connector authentication, checks the admitted worker generation and existing catalogue, and dispatches through `serve_laboratory_mcp`. Both profiles use one bounded worker admission/drain loop, with no automatic grant minting, replay or alternative executor. The public workflow API remains available. This is an embedding runtime, not a provisioned executable or live service; compile and native MCP execution pending.

Persistent workflow implementation a8862df and native two-step fixture 29136a3/c1f8e0f published. Exact source c1f8e0f86ac36dfb7b7c4aaddf95a7c7d0522797 is checked out at /data/arcum-lab/terminal-runtime-check.L3cZAHhp/mh-persistent-workflow on srv22075. `cargo check --locked --offline -p mh-sdk --tests` started as job_52352fa1dc3e; compiler still building dependencies, no exit result observed. The previous 3fb5ec0 SDK release build (job_89520089d702) is also running; do not label its binaries as the new revision. The native persistent two-step fixture is ignored and requires approved disposable SSDB and ANP identities. Previous native fixture provisioning restrictions remain in force. The independent grant owner, live Auth/AMF providers, executable activation, MCP service and operational signed install remain open.

The existing native application-cycle fixture now also contains a persistent two-step variant. It uses the real configured ANP listener, distinct durable workflow runs, independently issued exact route grants, two sequential steps on one admitted link, result receipts and explicit shutdown. This fixture remains ignored until approved native test infrastructure is available. Source compilation pending.

Persistent workflow destination: `serve_workflow_until_stopped` owns repeated authenticated pinned ANP application sessions, admits a fresh durable worker generation on each transport, sends that exact session to its independent local grant owner, and processes bounded, already-claimed workflow steps through the existing AMF/SSDB `serve_laboratory_step`. The owner supplies the exact placement, route, caller credential and preapproved grant; no grant is created from remote input. Stop drains the admitted operation, retires the generation and drops the old queue; failure or lost outcome closes without replay. No production gate or standalone executable activation is claimed. Compile and native configured-session tests pending.

Recovered on-disk native verification for 3fb5ec0e60e94edf2003284c2889fafc0a8bca3d on srv22075: configured application server compiled as part of `cargo test --locked --offline -p mh-sdk --lib worker`; exit 0, 12 passed, 0 failed, 4 ignored. Client predecessor 055fbbc also exited 0 with the same counts. Native configured-peer exchanges and actual persistent workflow/MCP destination service remain pending; no new production gate is closed.

Destination provisioning: `configured_application_server` opens the existing protected local ANP identity, verifies exact local and distinct peer pins, loads private TLS and binds the existing bounded application server. SDK consumers can now provision either endpoint without duplicating ANP setup. Binding is not a destination grant, worker admission, execution or production permit. A persistent authorized destination process remains necessary.

Native evidence recovered at 055fbbcca01cdd6bfe2f0e09f1e62f991b592d79: Rust 1.89.0 on srv22075, `cargo test --locked --offline -p mh-sdk --lib worker` exit 0, 12 passed, 0 failed, 4 ignored, 29 filtered. The configured client helper compiles; its actual identity/transport fixtures and the newly added server helper are not yet qualified.

Trusted consumer provisioning: `configured_application_client` opens the existing locally sealed ANP identity through a protected passphrase reader, checks the independently configured local and peer pins, loads the existing private TLS directory and builds the bounded application client without connecting. No new transport or execution authority. The SDK re-exports this helper for ordinary application startup. Compile and exact local identity fixture checks pending.

Recovered native SDK test evidence at c8c5bbbd45314e6a0471fc9597d7bd2c87e6fe50 on srv22075: `cargo test --locked --offline -p mh-sdk --lib worker` exited 0, 12 passed, zero failed, four ignored, 29 filtered out. The enrollment-before-CAS checks and existing application-server export compile. Native application-cycle and production gates remain open.

Re-export the existing pinned ANP ApplicationServer from the same SDK application boundary as ApplicationClient and ApplicationServerSession, so independently configured consumers can own a persistent destination listener without duplicating ANP or linking its internals. No new transport, grant or release permission.

Worker admission now checks local registered tenant, Agent kind, credential, budget, control epoch and deadline after independent authentication but before durable generation allocation. The local admission check is repeated after CAS; an intervening revocation cannot admit a connection. No scheduler lock is held during storage or external Auth. The regression exercises stale credential, foreign tenant, invalid control epoch and explicit generation jumps without superseding a valid connection. M14 remains partial; no singleton MCP, execution or production gate changes. Compilation pending for this revision.

Next-generation verification at edc0d00c9ad80b61c99d24c35bb3851c369ab5de on srv22075: `cargo test --locked --offline -p mh-ssdb worker_generations` exited 0; three tests passed, one native-store fixture ignored. The new atomic allocation test passed (tenant separation, concurrent CAS, supersession, overflow refusal). The subsequent SDK worker test was still running when inspected; no result is claimed. The persistent application service and native workflow cycle remain unqualified.

Persistent worker reconnect allocation: `WorkerGenerations::claim_next` uses the native compare-put store to allocate a strictly increasing generation from the last persisted value. `WorkerConnection::admit_next` requires an input generation of zero, independently authenticates before allocation, consumes the reserved generation even if local admission fails, and refuses conflicting/uncertain writes without retry. An authenticated restart no longer needs to know its previous counter. The existing native cycle uses this path. No network service startup, grant issuance or production gate change. Focused allocation and worker regressions pending.

Native VPS verification: exact source `36d85aa44dd0c2bcb6425ffa7f6d834086bac2af` built with Rust 1.89.0 and locked offline dependencies on srv22075. `cargo test --locked --offline -p mh-sdk --lib worker` exited 0: 12 passed, zero failed, four ignored, 29 filtered out; the new lifecycle regression passed. Parent `7b280b7` independently exited 0 with 11 passed and four ignored. Remote job notification reported no exit code after a gateway idle eviction; the actual on-disk Cargo logs and exit records were subsequently read and confirm completion. The ignored native application cycle was not run: an isolated fixture setup request was refused by the gateway command policy before execution. Do not treat this as live SSDB or cross-host qualification. See [evidence](../evidence/worker-lifecycle-20261215.md).

Worker transport lifecycle: `WorkerConnection` owns one authenticated and durably claimed connection, keeps no credential bytes, rechecks the stored generation and current liveness before a scheduler operation, requires independent authentication for each heartbeat, and retires its exact local link on denial or explicit shutdown. A superseded connection cannot disconnect a newer generation. Drop is best effort; normal shutdown calls disconnect explicitly. The native application-cycle fixture now uses this connection lifecycle. It does not start a network service, create an authority grant, or qualify production. Compilation and native verification remain pending.

Worker operation custody now requires an independently supplied application-scoped `WorkerGenerations` store. Durable generation is checked before worker authorization and destination grant consumption, and again at workflow/MCP result disclosure boundaries; missing, superseded or unreadable generations fail closed without acquiring the scheduler lock for the store read. The native application-cycle fixture uses `MH_WORKER_GENERATIONS_CONNECTION` and a durable admission claim. Local visible-guest execution checks at start and result collection; it is still operator-only and the production ZERO gate remains closed. No claim of atomic cross-process revocation, production service startup or qualification. Compile and native runtime checks pending.

The opt-in SDK worker-generation fence uses AMF SSDB compare-and-put before admitting an authenticated worker connection. With pinned SSDB-GRID c79369139058319d808599322df94fa7bd1aa439, one native test passed before a clean engine restart and one passed after it. Previously accepted generations were refused and the next generation was accepted. Twelve focused unit tests passed. This fixture qualifies the generation fence in a disposable lab. Normal startup wiring, scheduler ownership and M14 qualification remain pending.

The SDK now accepts a freshly authenticated worker connection or heartbeat
through the canonical AMF worker authenticator before applying the existing
enrollment and generation checks. It checks the authority deadline again at
admission. The focused SDK regression passed on non-root Linux x86_64 with
Rust 1.89.0, as did the separate worker and administrator authority regression.
The SDK test covered stale generations, rejection after revocation on the next
authentication, and a proof that expired before use. The existing M14 gates
remain open. Ordinary startup provisioning and live SSDB recovery still need
integration evidence.

Signed laboratory revision selection now verifies the installed slot before
changing `current` and supports explicit rollback to a retained slot. On
non-root Linux x86_64 with OpenSSL 3.5.7, an ML-DSA-65-signed disposable
fixture passed first selection, upgrade, exact retry, stale-selection refusal,
tampered-target refusal, and rollback from a damaged active slot. The fixture
used synthetic executables. Service restart and real-binary qualification
remain in the bulk test queue.

The laboratory application module re-exports the pinned ANP client and key-provider contract for trusted deployment composition. Reconnection does not authorize a request; each operation still requires current admission and one-use grants.

`mh_sdk::worker::workflow::application::exchange_validated` invokes the supplied response validator before ANP receipt acknowledgement. A rejected response drops the stream and closes the uncertain session; callers remain responsible for their own independent authorization and result verification.

Laboratory session generation changes now clear prior streams, and denied calls leave the generation fence unchanged. A backward clock reading cannot make a heartbeat fresh. The 19 focused session and link tests passed. This exercised the local laboratory link. Canonical ANP readiness and destination execution remain open.


**Reusable ANP control dialer**

The configured dialer retains its endpoint, exact peer address, TLS name and
identity pin. Its bounded reconnect loop repeats only closed, I/O-failed or
timed-out dials. Each dial performs the upstream proof and Ready exchange.
The loop neither carries pending work to a new channel nor proceeds past a
policy, identity or framing error. Both canonical release gates are checked
before endpoint creation. The three focused Rust tests passed for I/O retry, deadline and policy refusal, and gate refusal before construction. Canonical application streams and cross-host sessions remain pending upstream review.

**Configured ANP QUIC control adapter**

Mini Horizon now links the pinned canonical QUIC control adapter at runtime.
The listen and dial entry points require local address configuration and a
separately supplied exact peer identity pin. Both reject before creating a
socket while upstream ANP readiness or identity review is closed.
Application streams and off-box execution remain gated. The next functional
transport test requires the reviewed upstream release gate.

**ANP and AMF dependency compatibility batch**

Mini Horizon starts from `2366bee760597e47dd683b11d387522b5d18d7a5`.
The locked graph uses ANP `55ee28ca5fd86043597c435e3f8d1b4ceb2bfdf7`,
AMF `887d72711da3967452a97adaa844ce6a74e16eac`, Quinn 0.11.12 and
zeroize 1.9.1. The AMF revision updates the vendored libssdb client's
dependency pin. The SSDB engine is a separate process.

The compatibility regression links the ANP QUIC adapter and AMF into one
test binary. It checks the declared hybrid transport policy, the AMF
laboratory Guard's grant check and Mini Horizon's closed data-plane gate.
At that checkpoint the runtime's normal dependency tree excluded the adapter.

On Linux x86_64 with Rust 1.88.0, the workspace all-targets check and
`sh scripts/verify.sh` passed. The gate ran formatting, locked Clippy
with warnings denied, and 118 tests, including the new dependency
regression. `MH_SSDB_BIN` was unset during that run. AMF's isolated
`cargo test --locked --workspace` passed 364 tests. Its formatting and
production dependency checks also passed. [Verification output](../evidence/ANP-AMF-link.txt).

A separate SSDB executable built from the previous native-probe revision
`eecb1b9ce59345303d64145de9526d7ce277e90f`. Three non-root AMF tests
passed against that engine process with disposable state. They verified
grant persistence across a clean restart, replay fencing after SIGKILL
and reopening after an interrupted insert batch. The interrupt test
does not place the signal inside a specific page write.

The SentinelX gateway registry lists srv22073 and srv22075. SSH reached
both using the registry identities and verified host keys. This batch ran
in the Cloud sandbox. No candidate was deployed. Arcum Auth integration,
canonical remote application streams, ZERO, cross-host execution and
fleet-scale acceptance remain open.

## Previous runtime checkpoint

**CP-012** — 2026-12-10

Laboratory composition runtime on Linux x86_64. Not qualified. Not production.

## Evidence

`sh scripts/verify.sh` is the local gate. The test run for this checkpoint is
`evidence/CP-012-test.txt`. That run exited 0. Counting every `passed` total
in the log gives 117 passed and 0 failed, including doc-test harnesses that
ran zero tests. `MH_SSDB_BIN` was unset, so no live engine was claimed.
Earlier evidence stays in `evidence/`. Live SSDB cases run only when
`MH_SSDB_BIN` points at a local `ssdb` binary from `ssdb-grid` `eecb1b9`.
`mh_ssdb::claim()` is still `EngineNotQualified`.

## What changed

Central policy and service revisions that are not strictly newer are rejected.
The loopback inspection API returns 409 and keeps the current route.
`revoke_peer` removes membership without deleting policy. `withdraw_service`
drops a digest. A digest is still not a grant.

Relay offers carry a generation. An equal or older generation does not change
capacity. A newer generation is refused while a hold is outstanding.

`StreamMux::retire` frees a finished laboratory stream. The retired id cannot
be opened again. `AgentDirectory::leave_group` is audited and does not change
capabilities or budget. A full audit leaves the member in place.

Cancelling a job, or exhausting its attempts, cancels blocked dependents.
`claim` skips queue entries that are no longer ready. `LaboratorySession`
closes after a stale heartbeat and does not open a socket.

`execute_plan` stays closed. Off-box dispatch stays `RemoteUnqualified`.

## CP-012 gate status

Section 17 two-host acceptance is `"satisfied": false`.
Nothing in `registers/milestones.json` has `qualified: true`.
`Runtime::production()` is still refused.
`ReleaseGate::ANP_READY` is false. No ANP transport is started.
`anp-transport-quic` is not linked. The `zeroize` 1.9.1 and 1.8.2 pins were
not overridden.
Naming the hybrid profile still returns `HybridUnwired`.
ZERO is not open. Terminal V4 is not imported.
No crash was injected inside an SSDB page write.

## Next gap, in order

1. Do not open ZERO execution until `arcum-zero` records a PASS.
   Inspected HEAD remains `8a64fd0e` and its message says it is not a PASS.
2. Do not open an ANP transport until the upstream release gate is a reviewed
   true and `anp-transport-quic` is deliberately linked. Upstream `55ee28ca`
   still has `ANP_READY` false. The in-process draft exchange is not that
   transport.
3. A crash injected inside an SSDB page write. Killing the process during a
   client insert loop is not a torn-page test.
4. Extend a real two-host carrier through canonical ANP, AMF, and destination
   authority. The inert exchange does not satisfy section 17.

## Previous checkpoint

CP-011 planned AMF workflows without executing them, fenced relay enrollment,
and kept step spend inside existing capabilities. That evidence remains in
`evidence/CP-011-test.txt`.
