# Vendored sources

## leanSPHINCS and Keccak-256

`vendor/lean_sphincs` and `vendor/keccak256` are copied from
https://github.com/leanEthereum/leanVM (MIT or Apache-2.0).
The workspace `Cargo.toml` files were rewritten so the crates build outside
that workspace. The Rust sources are otherwise unchanged.

License texts: `LICENSE-MIT-leanVM`, `LICENSE-APACHE-leanVM`.

## leanVM prover

`vendor/leanVM` is the leanVM workspace at commit
`4747573cd981f0cd73c042486ced6bc698fb5682`, without `formal/`, `bindings/`,
and `doc/`. The compiled guest in `guest/compiled.txt` is included here even though upstream gitignores it,
so the prover builds without downloading the guest. `crates/pqms_prove` is the local binary that proves one
leanSPHINCS signature from `docs/lean-vector.json`.

## leanSPHINCS EVM verifier

`contracts/bytecode/leansphincs.hex` and `contracts/src/ILeanSphincs.sol`
come from https://github.com/ethereum/lean-sphincs (MIT or Apache-2.0).

## SLH-DSA and ML-DSA EVM verifiers

These runtime hex files come from https://github.com/ethereum/evm-pq-verifiers
at commit `26e5596f48784743feddbdc691fe073cf067e9b0a3c0f6f3ce35da2d7f9231bf`:

- `contracts/bytecode/SLHDSA128s.hex`
- `contracts/bytecode/MLDSA44.hex`
- `contracts/bytecode/MLDSA44Register.hex`
- `contracts/bytecode/MLDSA44Standalone.hex`
- `contracts/bytecode/MLDSAForward2.hex`
- `contracts/bytecode/MLDSA44Matrix3.hex`

`vendor/evm-pq-ref` holds the Python reference used to compute ML-DSA-44
junctions. License: `LICENSE-MIT-evm-pq-verifiers`.

## Other cryptography

ML-DSA-44 uses the `fips204` crate. SLH-DSA-SHA2-128s uses the `fips205` crate.
Both are MIT or Apache-2.0.
