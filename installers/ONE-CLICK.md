# Mini Horizon one-command laboratory installation

Use an independently authenticated, clean Git checkout of this repository, a non-root Linux x86_64 account, Rust and Cargo, CMake, and the locked dependencies already cached or supplied via a trusted Cargo directory-source configuration. Create a private build cache outside the checkout and a protected parent for a new installation prefix.

```sh
sh installers/install.sh --revision VERIFIED_40_HEX_MINI_HORIZON_REVISION --prefix NEW_PREFIX --target-dir PRIVATE_EXISTING_CACHE
```

For a verified local vendor configuration add `--vendor-config PATH_TO_CONFIG_TOML`. The installer verifies the exact checkout, builds the three existing runtime binaries and the local operator-visible guest launcher with `cargo build --locked --offline --release`, stages them atomically into a fresh prefix, checks the existing runtime diagnostic, and writes a source-bound SHA-256 inventory. No network downloads, automatic dependency installation, unsigned prebuilt artifacts, overwrite, public listener or root service activation.

Inspect with `NEW_PREFIX/bin/horizon-central`. The peer and MCP binaries retain their existing laboratory restrictions. This is a trusted-local-source installer, not an independently signed downloadable release or a production installer. Canonical ANP, ZERO, persistent destination execution, full dependency-linked installer execution and signed service lifecycle remain open. The signed offline distribution entry point is documented below.

The conventional guest launcher is installed as `NEW_PREFIX/bin/horizon-visible-guest`. It requires an independently approved QEMU binary, trusted root-owned kernel/initramfs, a non-root account with KVM access and explicit memory/time limits. It inherits an operator-visible serial console, with no guest networking or host filesystem sharing. It is not a remote execution service or canonical ZERO permit.

## Direct local guest report delivery

The existing installed `horizon-visible-guest --binary-report` emits a versioned binary result. The existing `horizon-peer` now has `report-serve` and `report-fetch` commands; no additional service or crate is installed. This is the opt-in local ANP report profile, not a production or cross-host execution grant.

Use the canonical ANP identity generator for separate pre-provisioned operator accounts/directories. Each private identity directory must contain `identity.public.json`, the sealed key store and a mode-0700 `tls` directory with mode-0600 `ca.der`, `cert.der`, `key.pk8` files. TLS leaf certificates must have the appropriate server/client usages and server name. Provision the mutual CA and peer ANP pin independently. Use a protected noninteractive passphrase input; do not put secrets in command arguments or shell history. Store report files with mode 0600 under an account-owned mode-0700 directory. The report ID is an explicit unique nonzero 32-digit lowercase hex identifier shared out of band for this single report.

```sh
# Existing local visible guest launcher: output only a locally authorized report.
umask 077
horizon-visible-guest --binary-report QEMU KERNEL INITRAMFS 128 60 > /PRIVATE/result.bin
# Run from separate local operator sessions with independently provisioned peer pins.
horizon-peer report-serve 127.0.0.1:8449 /PRIVATE/server ANP_CLIENT_PIN guest-a REPORT_ID /PRIVATE/result.bin < /PROTECTED/server-passphrase
horizon-peer report-fetch 127.0.0.1:8449 /PRIVATE/client ANP_SERVER_PIN guest-a REPORT_ID localhost < /PROTECTED/client-passphrase > /PRIVATE/received.bin
```

No secret is printed by the peer commands. The server consumes one locally selected report and expires after a bounded interval. The receiving process validates the report before emitting bytes. No remote guest launch, arbitrary file access, public bind, production grant or canonical ZERO qualification is enabled. Full dependency-linked execution still requires verification.

### Explicit configured report endpoints

The same existing peer executable also accepts `report-serve-configured LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID REPORT_FILE` and `report-fetch-configured LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID SERVER_NAME`. Both exact local/peer socket addresses are provided by the local operator, including the client source port. Use distinct, independently provisioned mutual TLS and canonical ANP identities. The server rejects other source sockets. The `guest-run-serve LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID QEMU KERNEL INITRAMFS MEMORY_MIB MAX_SECONDS` command starts the fixed visible guest locally, collects its real result and serves that result once on the existing ANP profile. Wait for the local report-listening indication before issuing the fetch from the separately approved peer. There is no network-triggered execution, remote path selection or additional daemon. The separate configured report profile is experimental; production ANP and canonical ZERO remain unqualified.

For a fresh report identity, use the pinned ANP CLI under the dedicated non-root account. Supply a protected passphrase file on stdin, with no interactive prompt. Keep the output pin for independent peer provisioning. Never replace an existing identity during restart.

```sh
umask 077
anp identity generate --out /PRIVATE/identity --passphrase-stdin < /PROTECTED/identity-passphrase
```

The configured peer requires a separate operator-provisioned private TLS directory under that identity with ca.der, cert.der and key.pk8. Provision the two peers independently. The passphrase reader accepts at most 4096 input bytes including an optional trailing LF or CRLF.

For either report fetch command, append `--output /PRIVATE/received.bin` to save a result under a private local directory. The peer checks the destination before dialing, validates and publishes the guest report using a no-replace rename before acknowledging file-mode delivery. An existing name, including a symlink, is refused. A lost acknowledgement can leave a locally published result; inspect it before any fresh authorization. Standard-output mode confirms validation only, not downstream persistence.

### Application report delivery

The existing `application-report-serve` and `application-report-fetch` commands use the bounded ANP application session. Both peers consume the exact locally supplied report ID in their private identity directories after authentication and before the exchange. The create-only marker is synchronized before use and retained even after failure or restart. Do not remove spent markers to retry; use a newly authorized ID. This is local durable replay protection, not a rollback-resistant or distributed authorization store.

With `--output`, the application-report receiver validates and publishes the report to its locally selected private destination before acknowledging delivery. If the receipt is lost, the published output and spent marker remain; inspect local state rather than retrying. Standard-output mode acknowledges validation only, not downstream persistence. The legacy report-profile file output now uses the same publish-before-acknowledge rule. No remote path selection, guest execution or production grant is added.

The linked ANP source is pinned to `6f2b655b0bff0efe4d2a24af19ab16c7ff384a91`. This is the source revision used for the runnable ANP laboratory CLI, not a signed or qualified production dependency.


## Signed offline binary distribution

The existing source installer produces the four runtime binaries and an exact
source-bound manifest. On a dedicated non-root release account, use a trusted
OpenSSL 3.5+ executable with ML-DSA-65 support to sign that already verified
installation into a distributable directory. The signer and verifier key are
independently provisioned and kept outside both directories. Signing keys
stay on the offline publisher, not on destination machines.

```sh
python3 -B installers/bundle.py pack SOURCE_INSTALL NEW_BUNDLE PRIVATE_KEY_PEM --revision VERIFIED_SHA
python3 -B installers/bundle.py verify BUNDLE TRUSTED_PUBLIC_KEY_PEM --revision VERIFIED_SHA
python3 -B installers/bundle.py install BUNDLE NEW_PREFIX TRUSTED_PUBLIC_KEY_PEM --revision VERIFIED_SHA
python3 -B installers/bundle.py verify NEW_PREFIX TRUSTED_PUBLIC_KEY_PEM --revision VERIFIED_SHA
```

If needed, put `--openssl /trusted/path/to/openssl` before the subcommand.
The publisher must have a private key accessible through OpenSSL; do not
put its passphrase into command-line arguments. The signature is ML-DSA-65
over the domain bytes `MH-BUNDLE1\n` followed by the exact manifest bytes.
The public key must have the canonical ML-DSA-65 SubjectPublicKeyInfo encoding.
The installer checks the independently pinned source revision and signature,
copies only the four known executable names while checking their digests,
synchronizes the files and publishes a fresh directory. Existing prefixes
are never deliberately replaced. If publication durability is uncertain,
verify the visible destination before retrying. No compiler is required on
a recipient with the supported OpenSSL runtime. No services, new grants,
remote execution, production approval or automatic upgrade are enabled.
This is a signed distribution entry point, not a claim that a native release
has already been built, signed or published. OpenSSL 3.5+ must be provisioned
from an independently trusted source on systems with an older version.

### Signed release selection and rollback

Create a dedicated mode-0700 directory for the installed revisions and keep
the public key and runtime state outside it. Install each signed bundle into
its own full-revision slot before selecting it.

```sh
python3 -B installers/bundle.py install OLD_BUNDLE RELEASES/OLD_SHA TRUSTED_PUBLIC_KEY_PEM --revision OLD_SHA
python3 -B installers/bundle.py select RELEASES TRUSTED_PUBLIC_KEY_PEM --expected none --revision OLD_SHA
python3 -B installers/bundle.py install NEW_BUNDLE RELEASES/NEW_SHA TRUSTED_PUBLIC_KEY_PEM --revision NEW_SHA
python3 -B installers/bundle.py select RELEASES TRUSTED_PUBLIC_KEY_PEM --expected OLD_SHA --revision NEW_SHA
```

The command verifies the selected slot's signature and executable digests,
then atomically switches `RELEASES/current` under the same lock as bundle
installation. Stop the managed processes before switching and use the chosen
revision's binaries for the next start. For rollback, reverse the two revision
arguments. Keep both slots and a compatible state backup. Selection does not
start services, migrate persistent data, or certify cross-revision state
compatibility. Repeat the exact command if publication durability is uncertain.

### Multiple reports over one authenticated application session

Use the existing peer executable, without any new service. In a private local
batch directory on each peer, create a mode-0600 `reports.txt` containing 1–32
unique nonzero report IDs (one lowercase 32-digit hexadecimal ID per line),
in identical order. Each responder input is `report-ID.bin`, a validated,
previously produced local guest report. The receiver creates that same name
in its separate local batch directory and refuses any existing destination.

```sh
horizon-peer application-report-batch-serve LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION PRIVATE_BATCH_DIR < /PROTECTED/passphrase
horizon-peer application-report-batch-fetch LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION PRIVATE_BATCH_DIR SERVER_NAME < /PROTECTED/passphrase
```

Both peers use one exact configured socket pair and independent identities,
a 120-second batch deadline, and a durable one-use marker for each report.
Validated outputs are published before their receipt; earlier outputs are
retained on partial failure. No automatic retry, network-selected files or
remote execution. A fresh authorization is required after uncertain delivery.

The existing local visible guest path also accepts
`application-guest-run-serve LOCAL PEER IDENTITY_DIR PEER_PIN DESTINATION REPORT_ID QEMU KERNEL INITRAMFS MEMORY_MIB MAX_SECONDS --report-output PRIVATE_FILE`.
It reserves a fresh private output and binds the exact locally authorized endpoint before execution. It consumes the report ID durably before running the locally selected immutable guest, then publishes the validated result before accepting a session on the ANP application profile. The local result survives interrupted delivery. Never repeat the execution using a spent ID. If delivery is uncertain, the operator may explicitly authorize a fresh ID to transfer the retained report without rerunning the guest. It never launches a guest
in response to a network message. The legacy report command remains available.
All production gates remain unchanged.

For a report-only Linux peer, build the existing binary with `cargo build --locked --offline -p horizon-peer --no-default-features`. The default build is unchanged. This omits the legacy AMF laboratory fixture commands; it does not qualify or replace the AMF-controlled workload path. It exposes only locally provisioned reports and locally initiated visible guest execution, without a remote launcher.
