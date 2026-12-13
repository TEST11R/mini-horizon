# Dependency register

Direct dependencies and their roles. Transitive crates are locked in `Cargo.lock`. The canonical ANP QUIC adapter is linked by `mh-anp` behind the upstream review gates.

| Crate | Source | Role | Patch | Crypto | Decision |
| --- | --- | --- | --- | --- | --- |
| `rustls` =0.23.46 | crates.io | TLS 1.3 state machine for `mh-hybrid` and laboratory QUIC | None | No primitives of its own | Adopted, not the ANP plane |
| `quinn` =0.11.12 | crates.io | Laboratory QUIC only. Features `runtime-tokio` and `rustls-aws-lc-rs` | None | Uses rustls | Shared Quinn version for laboratory QUIC and the ANP dependency regression. |
| `rcgen` =0.13.2 | crates.io | Loopback test certificate | None | Uses aws-lc via feature | Test identity only |
| `aws-lc-rs` =1.19.0 | crates.io | ML-DSA-65 release signatures, and the hybrid provider through rustls | None | C and assembly | Adopted. Not a homemade primitive. |

No homemade primitive was added. ML-DSA-65 is aws-lc. `anp-core` is linked and its release gate is false. No ANP transport is started.
No dependency audit tool was run beyond `cargo` resolving the lockfile.
No advisory database scan is claimed.

| Dependency | Source | Role | Crypto | Native code | Status |
| --- | --- | --- | --- | --- | --- |
| `amf-contracts` `amf-guard` `amf-storage` `amf-core` | git `TEST11R/arcum-amf` rev `887d72711da3967452a97adaa844ce6a74e16eac` | Authorization, catalogue, stream contract, SSDB client via AMF | AMF core uses `ed25519-dalek` and `sha2`. This checkpoint's tests do not call the signing path. | `libssdb` client feature uses `rustix` | Adopted as a library. Not vendored. |
| `anp-core` | git `TEST11R/arcum-protocol-build` rev `8fd54bcd5b1a2bc86d8047acb654b5d9b86ba221` | Draft framing, pre-auth negotiation, construction-2 pin, suite denylist, and the release-gate constant. No transport is called. | Upstream `aws-lc-rs` | aws-lc C/assembly | Linked. `ANP_READY` is false. |
| `anp-transport-quic` | Same exact Git revision as `anp-core` | Configured control transport and locked compatibility test alongside AMF | rustls with aws-lc-rs | aws-lc C/assembly | Both upstream gates must pass before socket creation. |
| `tokio` 1 | crates.io | Laboratory TCP and test runtime | None | No | Adopted |
| `serde` `serde_json` | crates.io | Acceptance-register test only (`horizon-central` dev-dependency) | None | No | Dev only |

## Session plane boundaries

| Candidate | Why it is not the data plane |
| --- | --- |
| quinn / `anp-transport-quic` | Mini Horizon creates no canonical ANP socket while `ANP_READY` or `IDENTITY_BINDING_FROZEN` is false. |
| rustls / aws-lc-rs | Linked only by `mh-hybrid` for one loopback handshake. Not attached to `mh-link` or ANP. aws-lc is C and assembly, not pure Rust. |
| tower, tracing, opentelemetry | Not required for this checkpoint. |
| rust-sdk MCP | MCP stays in linked `amf-core`. No second gateway. |
| libp2p / yamux | Not used. Would be a second network stack. |
| cedar, wasmtime, firecracker | Not used. |
| SQLite, PostgreSQL, Redis, redb | Forbidden as a fallback. AMF's redb feature is not enabled. |

`MemoryKvStore` comes from `amf-storage`. It is memory, not a database engine.

Platform executed: Linux x86_64. ARM64, Windows, and macOS were not built.


The ANP adapter reuses the existing `mh-session` reconnect delay and Tokio
timers. The canonical ANP and AMF pins are unchanged.
