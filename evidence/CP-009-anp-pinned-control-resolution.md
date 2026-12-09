# Canonical ANP control integration resolution

Upstream ANP 55ee28ca5fd86043597c435e3f8d1b4ceb2bfdf7 adds the actual pinned, exporter-bound hybrid QUIC control endpoint. The exact upstream build on srv-23447 passed 53 library tests (24 core, 1 keys, 28 transport). No application-stream permit or release gate is provided.

Mini Horizon 1021d2a09cf5a061ea99f2936047ba5d5fc83210: staged exact workspace runtime source blobs and manifests; resolved only dependency metadata using path substitutions for the three exact upstream ANP crates and the exact AMF a71d5aa57d01c752aba6074050e9cb1c13415643 manifest graph. AMF targets intentionally contained compile_error stubs because this attempt was resolver-only, not a compiled AMF substitute. Local candidate aligned Quinn from 0.11.9 to 0.11.12 and added an optional anp-transport-quic dependency.

Command: cargo metadata --format-version 1 --features mh-anp/draft-control

Exit 101: anp-transport-quic requires zeroize =1.9.1, while AMF's vendored libssdb requires zeroize =1.8.2. Cargo cannot select both exact semver-compatible versions. The canonical SSDB-GRID build/canonical-grid head 7fe41879ff5b45ca6b5a813ac40aeed1f7f11d42 still pins 1.8.2 in libssdb. Reconcile and qualify the canonical dependencies before embedded linking; no downgrade, vendored manifest override or production activation is used.

Evidence: /mnt/arcum-lab/anp-pinned-transport-20261209/mh-integration/graph.log
SHA-256: fc8bcef857a877c3aa2c5f9484856bfd3676bf0550347c2e0d9ba5ce0867183a

No MH dependency manifests, runtime source, lockfile or acceptance gates changed. Both original VPS agent connections were offline; public HTTPS health returned 200 for both sites from the alternative lab host. No deployment or two-host acceptance occurred.
