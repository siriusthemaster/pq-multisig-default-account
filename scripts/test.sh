#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.foundry/bin:$HOME/.local/bin:$PATH"
cd "$ROOT"
cargo test -p pq-multisig-default-account --release -- --test-threads=1
cargo build -p pq-multisig-default-account --release
./target/release/pqms dump-vector --out docs/lean-vector.json
python3 "$ROOT/scripts/add-junctions.py" docs/lean-vector.json
cd "$ROOT/contracts"
forge test
cd "$ROOT/contracts/halmos"
halmos --contract PolicyHalmosTest
