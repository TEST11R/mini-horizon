#!/bin/sh
# Local qualification entrypoint. This does not call GitHub Actions.
# mh-hybrid builds aws-lc, which needs CMake.
set -eu
cd "$(dirname "$0")/.."
if ! command -v cmake >/dev/null 2>&1; then
  echo "cmake is required to build aws-lc for mh-hybrid" >&2
  exit 1
fi
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
