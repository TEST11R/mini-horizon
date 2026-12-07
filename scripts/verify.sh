#!/bin/sh
# Local qualification entrypoint. This does not call GitHub Actions.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
