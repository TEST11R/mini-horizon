# Signed Mini Horizon laboratory distribution — 2026-12-14

The pinned Mini Horizon checkout at `ed31ad79918eae404c51fc576847baccd8fa83b9` on srv22075 produced the release binaries for horizon-central, horizon-peer and horizon-mcp. The existing pinned build log reports exit 0 and the exact Git revisions of ANP (6f2b655b0bff0efe4d2a24af19ab16c7ff384a91) and AMF (11e70ad36e7e586ab9de1e8e9dd64447a3575960). The fourth binary, horizon-visible-guest, was subsequently built using the same checkout and target cache with `cargo build --release --locked --offline -j1 -p mh-zero --bin horizon-visible-guest` (exit 0).

Build records: /data/arcum-lab/codex-release-verified-20261214/horizon-pinned-release.log and horizon-pinned-visible-guest.log. The tracked checkout contents matched HEAD at packaging time; an untracked Python bytecode directory was present. This record is not independent production-source certification.

The four actual built executables were copied to an isolated non-root staging directory on srv22075 and passed the existing stage_binaries diagnostic. The existing bundle.py pack, verify, install and verify commands completed successfully with OpenSSL 3.5.5 and a freshly generated laboratory-only ML-DSA-65 key. Each installed executable was compared byte-for-byte with the build output.

- Bundle: /data/arcum-lab/horizon-signed-ed31ad7.ieCdmxhw/bundle
- Installed copy: /data/arcum-lab/horizon-signed-ed31ad7.ieCdmxhw/installed
- Manifest SHA-256: 7a9ecc4a1f17afc26922718e95b9f7fc313ed5c0a3cc35c207bcc8493b11098e
- Signature SHA-256: d244f4f930308a79e5b2e784fc98806113e3cfed1f9fe52d3995076e76937816
- Lab public key SHA-256: 3865c543a68b7d588c114dc40004b2f2769811b015f31dacee13cb9bc5c9ca73

The installed horizon-central diagnostic reports CP-012, embedded mode, anp-binding not-wired, zero-permit false and production-constructor refused. The existing services were not replaced. This is a signed offline laboratory installation, not an activated production worker, remote workload acceptance, or qualified production installer. Trusted runtime authority and normal application startup integration remain open.
