# Dependency register

CP-012 direct dependencies. Transitive crates are locked in `Cargo.lock`. No new upstream crate was added. `mh-sdk` now depends on `mh-amf` and `amf-contracts`, which were already in the workspace. `WorkflowPlanner` is called. `workflow_runtime` is not.

| Crate | Source | Role | Patch | Crypto | Decision |
| --- | --- | --- | --- | --- | --- |
| `rustls` =0.23.46 | crates.io | TLS 1.3 state machine for `mh-hybrid` and laboratory QUIC | None | No primitives of its own | Adopted, not the ANP plane |
| `quinn` =0.11.9 | crates.io | Laboratory QUIC only. Features `runtime-tokio` and `rustls-aws-lc-rs` | None | Uses rustls | Adopted for one loopback. Not `anp-transport-quic`. |
| `rcgen` =0.13.2 | crates.io | Loopback test certificate | None | Uses aws-lc via feature | Test identity only |
| `aws-lc-rs` =1.19.0 | crates.io | ML-DSA-65 release signatures, and the hybrid provider through rustls | None | C and assembly | Adopted. Not a homemade primitive. |

No homemade primitive was added. ML-DSA-65 is aws-lc. `anp-core` is linked and its release gate is false. No ANP transport is started.
No dependency audit tool was run beyond `cargo` resolving the lockfile.
No advisory database scan is claimed.

| Dependency | Source | Role | Crypto | Native code | Status |
| --- | --- | --- | --- | --- | --- |
| `amf-contracts` `amf-guard` `amf-storage` `amf-core` | git `TEST11R/arcum-amf` rev `a71d5aa57d01c752aba6074050e9cb1c13415643` | Authorization, catalogue, stream contract, SSDB client via AMF | AMF core uses `ed25519-dalek` and `sha2`. This checkpoint's tests do not call the signing path. | `libssdb` client feature uses `rustix` | Adopted as a library. Not vendored. |
| `anp-core` | git `TEST11R/arcum-protocol-build` rev `d1d754c1c2b9490b78da8b6db2d8d20629683f0c` | Draft framing, pre-auth negotiation, construction-2 pin, suite denylist, and the release-gate constant. No transport is called. | Upstream `aws-lc-rs` | aws-lc C/assembly | Linked. `ANP_READY` is false. |
| `tokio` 1 | crates.io | Laboratory TCP and test runtime | None | No | Adopted |
| `serde` `serde_json` | crates.io | Acceptance-register test only (`horizon-central` dev-dependency) | None | No | Dev only |

## Evaluated and not adopted as the session plane

| Candidate | Why it is not the data plane |
| --- | --- |
| quinn / `anp-transport-quic` | `anp-transport-quic` is not linked. `quinn` 0.11.9 is linked only by `mh-quic` for one loopback. `ANP_READY` is false. |
| rustls / aws-lc-rs | Linked only by `mh-hybrid` for one loopback handshake. Not attached to `mh-link` or ANP. aws-lc is C and assembly, not pure Rust. |
| tower, tracing, opentelemetry | Not required for this checkpoint. |
| rust-sdk MCP | MCP stays in linked `amf-core`. No second gateway. |
| libp2p / yamux | Not used. Would be a second network stack. |
| cedar, wasmtime, firecracker | Not used. |
| SQLite, PostgreSQL, Redis, redb | Forbidden as a fallback. AMF's redb feature is not enabled. |

`MemoryKvStore` comes from `amf-storage`. It is memory, not a database engine.

Platform executed: Linux x86_64. ARM64, Windows, and macOS were not built.
