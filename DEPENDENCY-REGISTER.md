# Dependency register

CP-004 direct dependencies. Transitive crates are locked in `Cargo.lock`.
No new cryptographic provider was added in this checkpoint.
No dependency audit tool was run beyond `cargo` resolving the lockfile.
No advisory database scan is claimed.

| Dependency | Source | Role | Crypto | Native code | Status |
| --- | --- | --- | --- | --- | --- |
| `amf-contracts` `amf-guard` `amf-storage` `amf-core` | git `TEST11R/arcum-amf` rev `a71d5aa57d01c752aba6074050e9cb1c13415643` | Authorization, catalogue, stream contract, SSDB client via AMF | AMF core uses `ed25519-dalek` and `sha2`. This checkpoint's tests do not call the signing path. | `libssdb` client feature uses `rustix` | Adopted as a library. Not vendored. |
| `tokio` 1 | crates.io | Laboratory TCP and test runtime | None | No | Adopted |
| `serde` `serde_json` | crates.io | Acceptance-register test only (`horizon-central` dev-dependency) | None | No | Dev only |

## Evaluated and not adopted in CP-002

| Candidate | Why it is not linked |
| --- | --- |
| quinn / `anp-transport-quic` | Present in canonical ANP. Not linked. `ANP_READY` is false, and `anp-core` requires `aws-lc-rs`. |
| rustls / aws-lc-rs | Required for the hybrid profile. CMake is not available in this laboratory, and no handshake was wired. Naming the profile returns `HybridUnwired`. |
| tower, tracing, opentelemetry | Not required for this checkpoint. |
| rust-sdk MCP | MCP stays in linked `amf-core`. No second gateway. |
| libp2p / yamux | Not used. Would be a second network stack. |
| cedar, wasmtime, firecracker | Not used. |
| SQLite, PostgreSQL, Redis, redb | Forbidden as a fallback. AMF's redb feature is not enabled. |

`MemoryKvStore` comes from `amf-storage`. It is memory, not a database engine.

Platform executed: Linux x86_64. ARM64, Windows, and macOS were not built.
