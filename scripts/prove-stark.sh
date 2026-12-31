#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export CARGO_PROFILE_RELEASE_LTO=false
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"
cargo build --manifest-path vendor/leanVM/Cargo.toml -p pqms_prove --release
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/vendor/leanVM/target}"
"$TARGET_DIR/release/pqms_prove" docs/lean-vector.json docs/stark-measure.json
