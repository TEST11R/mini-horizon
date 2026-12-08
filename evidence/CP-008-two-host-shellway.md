# Two independent host hybrid QUIC laboratory — CP-008 extension

Base: CP-008 `b1efa3bf6afb7dafe84cb8d7768bca9bde705c5a`. This is a laboratory evidence extension, not a new qualified checkpoint or an ANP release. No production, effect, ZERO, AMF, SSDB or section 17 readiness flag was changed.

## Implementation

`mh-hybrid` adds mutually authenticated laboratory QUIC configurations using the existing rustls/aws-lc provider. The server trusts only the provisioned peer certificate, the client trusts only the provisioned server certificate, and the example checks the exact leaf on both established connections. The example binds to an explicit local address, filters the permitted remote IP, accepts at most eight attempts, has a 40-second overall deadline and an eight-second idle limit, allows two bidirectional streams and no unidirectional streams. Only fixed inert messages of four bytes are accepted. Classical mode is exclusively a negative-test client. A valid downgrade refusal must be a peer QUIC TLS HandshakeFailure alert (0x128); timeout or route failure is not sufficient. No file, command, workload, MCP or product execution is exposed.

## Reproduction

Build from the pinned repository:
`cargo build --locked -p mh-quic --example two_host_lab`.
Use independently generated one-day laboratory X.509 certificates and private DER PKCS#8 keys with mode 0600; use a server certificate valid for DNS localhost (the name used by the lab client). Transfer only public certificate pins through a trusted operator channel. Use independent non-root lab processes, a peer-only temporary firewall rule, and remove the rule and listener after the test.

- Server: `two_host_lab serve BIND_ADDRESS:PORT CLIENT_IP LOCAL_CERT.der ABSOLUTE_PRIVATE_KEY.der PEER_CERT.der`
- Negative client: `two_host_lab client SERVER_ADDRESS:PORT LOCAL_CERT.der ABSOLUTE_PRIVATE_KEY.der SERVER_CERT.der classical`
- Positive client: same command with `hybrid`.
- For separate negative pin checks, substitute an independently generated, untrusted certificate for either the server pin or the client certificate/key pair. Follow with the correctly provisioned client.

## Executed evidence — 2026-12-08

- Independent Ubuntu Linux x86_64 hosts srv22075 (server) and srv22073 (client), non-root nobody processes. Separate generated local private keys; only public certificates exchanged.
- Rust 1.89.0; exact upstream four-crate subset (mh-contracts, mh-profile, mh-hybrid, mh-quic). The original upstream manifest and lock were retained; the disposable build reduced workspace membership and removed unused lock entries. All 87 selected package version/source/checksum tuples match the CP-008 lock. No new dependency version, private source copying or alternative cryptographic primitive. AWS-LC's own cc builder used because CMake was unavailable. Build exit 0, formatting check exit 0. The four-crate subset unit tests: 6 passed, 0 failed (not the complete workspace gate).
- Initial successful stripped example SHA-256: `21db369a460aeab5cfc18094fb868e3cb1fcbd8c41764b6394ba05f66a533d17`. Identical hash verified after transfer to the second host.
- First actual two-host hybrid session succeeded; the classical assertion initially checked the wrong Quinn error variant. Corrected it to require the peer ConnectionClosed alert. Rebuilt, transferred, hash-verified and repeated.
- Classical: PASS, explicit peer TLS alert 0x128, exit 0. Correct mutual pins: PASS, two separate concurrent client streams with distinct replies, explicit verified client closure, client and server exit 0.
- Independent negative session: wrong server pin rejected with UnknownIssuer, client exit 1; wrong client certificate rejected with UnknownIssuer at the server, client exit 1. A correct client succeeded afterward, server exit 0. Neither denial was a timeout.
- Temporary peer-only TCP artifact-transfer and UDP test rules and listeners were removed and checked absent. Artifact transport used certificate-pinned HTTPS; it is not ANP evidence.
- Source blobs verified after publication: mh-hybrid/src/lib.rs `bdba3e17336039833473f212af39813eca4e9ef4`; mh-quic/examples/two_host_lab.rs `5ac03cc0011b6c14cc675035a5933c7f2bac5cca`.

Lab logs and pinned input manifests: `/data/arcum-lab/mh-two-host.tWRhso` on srv22075 (build.log, build-retry.log, subset-tests.log, server-retry.log, server-pins.log). After removing a Clippy unneeded-unit warning, formatting, Clippy with warnings denied, and the example rebuild all exited 0 for the four-crate subset. The final source blob for mh-quic/examples/two_host_lab.rs is `4ddc362f94bb94fe8f5c5815c42c4a5d01650792` (commit `4e371afdea78822207243d0d55a3849f30448f33`). Final stripped artifact SHA-256 `ad234741cb2333eed51ba38a33d73e32f02934671eb42a3bb9e7513b8fac7743` was verified on both hosts. Repeated all four cases using this final binary: classical explicitly denied 0x128, wrong server pin and wrong client certificate denied UnknownIssuer, correct hybrid mutual pins and both streams passed; server exit 0 after three refused handshakes. Logs: clippy-retry.log, build-lint-fix.log, server-final.log. The complete upstream workspace gate was not run. This evidence establishes real inter-host laboratory QUIC with mutual certificate checks, not canonical ANP, a qualified persistent session, AMF remote authorization, destination ZERO execution, torn-write recovery, section 17 acceptance or Terminal activation.
