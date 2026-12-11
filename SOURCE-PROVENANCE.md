# Source provenance

Recorded 2026-12-07 from the GitHub API and, for AMF, a depth-1 clone whose
`HEAD` matched the API commit. Upstream test suites were not re-run. No
proprietary or `UNLICENSED` source was copied.

Current dependency compatibility batch uses AMF `887d72711da3967452a97adaa844ce6a74e16eac` with the
vendored client pin updated to zeroize 1.9.1, and ANP `55ee28ca5fd86043597c435e3f8d1b4ceb2bfdf7`.
The entries below document the preceding provenance inspection.

| Repository | Commit | Imported into this repo | License observed | Compatibility | Security state observed | Test evidence |
| --- | --- | --- | --- | --- | --- | --- |
| [arcum-amf](https://github.com/TEST11R/arcum-amf) | `a71d5aa57d01c752aba6074050e9cb1c13415643` | Git dependency: `amf-contracts`, `amf-guard`, `amf-storage`, `amf-core`, vendored `libssdb` client pulled by AMF. No source copy. CP-011 calls `WorkflowPlanner::plan` only. | Apache-2.0 in workspace manifest | Rust 1.88, edition 2021 | README: library tested locally; not a production-qualified fabric; no live SSDB in that run | Not re-run here. This workspace calls Guard, the catalogue, and the planner. The workflow runtime is not started. |
| [arcum-protocol-build](https://github.com/TEST11R/arcum-protocol-build) | `d1d754c1c2b9490b78da8b6db2d8d20629683f0c` | `mh-anp` depends on `anp-core`. CP-010 calls draft framing, `PreAuthNegotiation`, the construction-2 pin, and the suite denylist in process. `ReleaseGate::ANP_READY` is false. `anp-transport-quic` is not a dependency. | Not copied. Workspace manifest had no license field in the inspected `Cargo.toml`. | Crates `anp-core`, `anp-transport-quic`, `anp-keys-aws-lc`, `anp-runtime`, others | Commit message and `release_gate.rs`: `ANP_READY` stays false. G0–G6 stay open. Not a specialist audit. | Compiled. In-process draft exchange. Transport not started. Upstream tests not re-run. |
| [arcum-router-manager](https://github.com/TEST11R/arcum-router-manager) | `fe6912026e7d4b1e0e60bb632daa9f64dfe70379` | None. Python/service tree, not a Rust core dependency. | Not imported | Not a native core | Not assessed | Not run |
| [arcum-app-router-lib](https://github.com/TEST11R/arcum-app-router-lib) | `606f2d2de508449d48296000a0614ee970e9462b` | None. Python/PHP tree. | Not imported | Foreign runtime would violate the native-core rule | Not assessed | Not run |
| [arcum-auth](https://github.com/TEST11R/arcum-auth) | `cfb9deac5744016aabb50b618376645f6309bf10` | None. Interface study only. | `LicenseRef-proprietary` | Not imported | Commit describes workload socket and hybrid TLS on 127.0.0.1:8443 with `cmvp_validated` false | Not run. Not integrated. |
| [arcum-zero](https://github.com/TEST11R/arcum-zero) | `8a64fd0e32a9c4b662737024da987b9be4aecc66` | None. Commit id recorded by `mh-zero`. | Not copied | Linux LSM/seccomp work. Not an application library. | Commit says the change is not a PASS. | Not run |
| [arcum-zero-pipeline](https://github.com/TEST11R/arcum-zero-pipeline) | `d12168c0865e38567379b96c9aee60b1a273702f` | None | Not copied | Pipeline docs and labs | Not assessed | Not run |
| [ssdb-grid](https://github.com/TEST11R/ssdb-grid) | provenance pin `02d5c72a74cc2d9440f143fc75207560eaa8e07b`; probe binary `eecb1b9ce59345303d64145de9526d7ce277e90f` | None directly. AMF vendors its own `libssdb` client. That client.rs matched the probe tree byte for byte. Engine not linked. | Not copied from this commit | Client/engine split | One separate process stored one grant and a connector snapshot. A clean stop and a SIGKILL after the call returned both kept the consumed nonce. Not qualified. Not a torn write. | `MH_SSDB_BIN` probe plus missing-file failure |
| [arcum-terminal-v4](https://github.com/TEST11R/arcum-terminal-v4) | `a7f96311491b627893849c4fb653f65227a6583f` | None | `UNLICENSED` | Not imported | Commit: live observation recovery remains unqualified | Not run |
| [arc-installers](https://github.com/TEST11R/arc-installers) | `c76d4fff3560fc76e2fb9e6735b472043805ac96` | None | Not copied | Out of scope for CP-001 | Not assessed | Not run |
| [glow-flame-iris-cedar](https://github.com/TEST11R/glow-flame-iris-cedar) | tree `56b00f873302f087fd468bd3e6bae7c78b87b7cf` | None | n/a | Web scaffold. No `Cargo.toml` found by code search. | Not infrastructure | Not imported |

Earlier cedar work is not the Mini Horizon engine. This repository starts at CP-001.
