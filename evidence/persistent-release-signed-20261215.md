# Current signed laboratory release — 2026-12-15

Exact implementation e5919a1a509e692aa2eb3453adecdefec09ad55d. Focused worker regressions: 13 passed, zero failed, five ignored. Locked offline optimized release of horizon-central, horizon-peer, horizon-mcp and horizon-visible-guest completed. The existing installer staged the four executables, signed with an isolated ML-DSA-65 laboratory key using OpenSSL 3.5.5, verified the bundle, installed the exact revision, verified the installed stage, and selected that revision for the next lab start. Exit 0 and manifest, signature and public key checksums independently reverified.

Package: /data/arcum-lab/horizon-signed-e5919a1.BEwjV46i/bundle.
Installed slot: /data/arcum-lab/horizon-signed-e5919a1.BEwjV46i/releases/e5919a1a509e692aa2eb3453adecdefec09ad55d.
Manifest SHA256 e4f463996f833da0c8b5617cdd5c6d872ea6728390ab353ce9966ebd6e4f443d.
Signature SHA256 12dae77e2f9b72eee039f75c91cfda77089945e65b19827d8e324d3abd42fd83.
Lab public key SHA256 59ae979b63a3c81109d7d348fe12ec6f54d78fcb68396534398b50607443ae6b.

Evidence: /data/arcum-lab/terminal-runtime-check.L3cZAHhp/mh-current-release.*, mh-current-guest.*, mh-current-signed.*. No services started or replaced. Executables still do not activate the persistent SDK service; normal startup requires independently provisioned live Auth, AMF owner, durable native SSDB and ANP bindings. The earlier refusal of native fixture setup remains in force. No cross-host workload qualification or production readiness claim.
