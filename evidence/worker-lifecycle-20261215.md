# Worker lifecycle verification — 2026-12-15

Native VPS verification: exact source `36d85aa44dd0c2bcb6425ffa7f6d834086bac2af` built with Rust 1.89.0 and locked offline dependencies on srv22075. `cargo test --locked --offline -p mh-sdk --lib worker` exited 0: 12 passed, zero failed, four ignored, 29 filtered out; the new lifecycle regression passed. Parent `7b280b7` independently exited 0 with 11 passed and four ignored. Remote job notification reported no exit code after a gateway idle eviction; the actual on-disk Cargo logs and exit records were subsequently read and confirm completion. The ignored native application cycle was not run: an isolated fixture setup request was refused by the gateway command policy before execution. Do not treat this as live SSDB or cross-host qualification. See [evidence](../evidence/worker-lifecycle-20261215.md).

- VPS workspace: `/data/arcum-lab/final-integration.n6ZCcdpz`.
- Exact checkout: `horizon-lifecycle` at `36d85aa44dd0c2bcb6425ffa7f6d834086bac2af`.
- Logs: `mh-lifecycle-tests.log`, `mh-lifecycle-tests.exit`, `mh-worker-tests.log`, `mh-worker-tests.exit`.
- Cargo command: `cargo test --locked --offline -p mh-sdk --lib worker`.
- The passed new test is `worker::tests::worker_connection_retires_failed_heartbeat_and_superseded_links`.
- Four ignored tests: authenticated_run_cancellation, native_application_cycle, durable_admission, visible_scheduler_kvm.
- No production service or existing deployment state changed.

## Continuation

Re-use the tested target cache and exact source. Provision a fresh disposable native workflow and generation store only through an approved operation; use paired laboratory ANP identities without exporting credentials. Run the ignored cycle and capture actual logs/exit. Then implement normal persistent worker service startup with real independent Auth, durable grant provisioning, scheduling and shutdown. Keep production transport and ZERO gates closed until qualified.
