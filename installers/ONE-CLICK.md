# Mini Horizon one-command laboratory installation

Use an independently authenticated, clean Git checkout of this repository, a non-root Linux x86_64 account, Rust and Cargo, CMake, and the locked dependencies already cached or supplied via a trusted Cargo directory-source configuration. Create a private build cache outside the checkout and a protected parent for a new installation prefix.

```sh
sh installers/install.sh --revision VERIFIED_40_HEX_MINI_HORIZON_REVISION --prefix NEW_PREFIX --target-dir PRIVATE_EXISTING_CACHE
```

For a verified local vendor configuration add `--vendor-config PATH_TO_CONFIG_TOML`. The installer verifies the exact checkout, builds the three existing binaries with `cargo build --locked --offline --release`, stages them atomically into a fresh prefix, checks the existing runtime diagnostic, and writes a source-bound SHA-256 inventory. No network downloads, automatic dependency installation, unsigned prebuilt artifacts, overwrite, public listener or root service activation.

Inspect with `NEW_PREFIX/bin/horizon-central`. The peer and MCP binaries retain their existing laboratory restrictions. This is a trusted-local-source installer, not an independently signed downloadable release or a production installer. Canonical ANP, ZERO, persistent destination execution, full dependency-linked installer execution and signed service lifecycle remain open.
