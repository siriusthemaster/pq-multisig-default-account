# pq-multisig-default-account

Local research prototype of an EIP-8141 default account authorized by a 2-of-3
post-quantum multisig. The three algorithms are leanSPHINCS, SLH-DSA-SHA2-128s,
and ML-DSA-44.

This is a model. It is not a client implementation, and it is not deployed.

Spending on Ethereum mainnet today is authorized by secp256k1. That is not
post-quantum.

## Diagram

![2-of-3 post-quantum default account](docs/architecture.svg)

Any two of the three keys can authorize. One key is not enough. The same
algorithm twice is rejected. The same key id twice is rejected.

## What this prototype does

1. The Rust SDK creates the three keys, derives a CREATE2 address with the
   draft's factory and salt, simplified initcode, from the multisig commitment,
   signs a frame-transaction sighash with any 2 of 3, and verifies.
2. Foundry models the default-account VERIFY path with the real EVM verifiers:
   the leanSPHINCS verifier, `SLHDSA128s`, and `MLDSA44` from
   ethereum/evm-pq-verifiers. The signatures are the SDK vector in
   `docs/lean-vector.json`.
3. leanVM produces a real STARK that the committed leanSPHINCS key signed the
   bound lean message. The proof is checked by the native leanVM verifier.
4. The gas table separates measured Foundry gas, the real STARK measurements,
   and the modelled EIP-8288 verifier cost.

## Real VERIFY path

`contracts/src/RealPqVerifier.sol` calls:

- leanSPHINCS `verify(pk, message, sig)`, message = bound || 8 zero bytes
- `SLHDSA128s` with `pk || sig || bound`
- registered `MLDSA44` with `key_0 || sig || junctions || bound`

The registered ML-DSA-44 path needs a one-time key registration and 600 bytes
of junctions. Junctions are computed from the public key, the signature, and
the message by `scripts/add-junctions.py`. They are not secret. The Foundry
member signature for that path is `sig || junctions`. The presented public key
must hash to the key that was registered. A key of the right length is not
enough.

The native aggregate verifier recomputes member ids and the commitment from
the three keys in the proof, and requires that commitment to match the stored
one. `DefaultAccountVerify` pins the aggregate verifier at construction. The
verifier address is not taken from calldata.

`MLDSA44Standalone` is also measured. It takes the standard public key in
calldata and needs no registration.

Policy tests that do not need real signatures still use the mock verifier.
Halmos checks the pure 2-of-3 policy.

## Aggregated proof: what was built

leanVM at commit `4747573cd981f0cd73c042486ced6bc698fb5682` proved this
statement for the SDK vector:

> the committed leanSPHINCS key signed the 40-byte lean message derived from
> the bound sighash

Measured on this machine, release build, `RUSTFLAGS=-C target-cpu=native`,
2 threads, low-memory prover, `log_inv_rate = 1`:

| Measurement | Value |
| --- | --- |
| Prover setup | 694.883 ms |
| Proving time | 99.368 ms |
| Proof size | 259,824 bytes |
| Native verify time | 20.787 ms |
| Peak RSS during one prove | 165,892 KiB |

Earlier runs on the same build gave proving times near 96 ms to 99 ms, and
native verify times near 20 ms. Proof size was 259,824 bytes on every run.
The numbers in the table are the run written to `docs/stark-measure.json`.
Peak RSS was sampled on an earlier run of the same binary.

The full statement "2 distinct-algorithm keys from the committed set signed
this sighash" was not proved. leanVM aggregates leanSPHINCS claims. It does
not express:

- SLH-DSA-SHA2-128s verification
- ML-DSA-44 verification
- the 2-of-3 policy, including distinct algorithms and distinct keys
- membership of both keys in the committed key set
- binding of chain id, account, and nonce, except that the leanSPHINCS
  message is `bound || 8 zero bytes`

The second signature of a pair is still checked natively by the SDK, and on
the EVM by the real verifiers. The on-chain aggregate helper in this
repository still checks the native `PQMSAGG1` encoding. It is not a STARK
verifier.

EIP-8288 `LEANSTARK_VERIFICATION_GAS = 30,000` stays a modelled number from
the EIP text. It was not measured here. Do not read 20,000 to 40,000 gas as a
measured result of this repository.

## Gas

Foundry execution gas on the SDK vector. Direct rows are one verifier call
with the arguments already in memory. The leanSPHINCS figure 82,212 is the
bare `verify` call in `LeanSphincsGas.t.sol`. The 86,088 log in
`RealVerify.t.sol` includes building the 40-byte lean message before that
call. VERIFY rows are the research `DefaultAccountVerify.verify` model: bound
message, Keystore lookup, 2-of-3 policy, and two real verifier calls. These
are not full transaction costs. The registered ML-DSA-44 row does not include
the one-time registration.

| Path | Gas | Kind |
| --- | --- | --- |
| Direct leanSPHINCS EVM `verify` | 82,212 | measured here |
| Direct SLH-DSA-SHA2-128s `SLHDSA128s` | 465,513 | measured here |
| Direct ML-DSA-44 registered `MLDSA44` | 382,643 | measured here |
| Direct ML-DSA-44 `MLDSA44Standalone` | 3,079,394 | measured here |
| Real 2-of-3 VERIFY, leanSPHINCS + SLH-DSA-SHA2-128s | 941,479 | measured here |
| Real 2-of-3 VERIFY, leanSPHINCS + ML-DSA-44 registered | 729,525 | measured here |
| Real 2-of-3 VERIFY, SLH-DSA-SHA2-128s + ML-DSA-44 registered | 1,132,623 | measured here |
| Real 2-of-3 VERIFY, leanSPHINCS + ML-DSA-44 standalone | 3,460,540 | measured here |
| Real 2-of-3 VERIFY, SLH-DSA-SHA2-128s + ML-DSA-44 standalone | 3,821,448 | measured here |
| Modelled STARK VERIFY path, EIP-8288 `LEANSTARK_VERIFICATION_GAS` | 30,000 | modelled, not measured |
| Modelled EIP-8288 leanSPHINCS dependency | 3,000 per signature | modelled, not measured |

The modelled STARK path is the EIP-8288 verifier cost. It is not a Foundry
measurement, and this repository does not include an EVM leanSTARK verifier.

Published figures from the upstream repositories, not remeasured as
transaction costs here: leanSPHINCS execution 80,783 to 80,861;
SLH-DSA-SHA2-128s execution 0.50M to 0.53M; registered ML-DSA-44 execution
379,856; standalone ML-DSA-44 execution 3.07M.

## Commands

```sh
# SDK
cargo test -p pq-multisig-default-account --release -- --test-threads=1
cargo build -p pq-multisig-default-account --release

./target/release/pqms keygen --out /tmp/pqms-keys.json
./target/release/pqms address --keys /tmp/pqms-keys.json --authenticator 0x1111111111111111111111111111111111111111

# sighash, then any 2 of 3
SIGHASH=$(./target/release/pqms sighash --chain 11155111 --nonce 7 --sender 0x4242424242424242424242424242424242424242 --calldata 0x70716d73)
./target/release/pqms sign --keys /tmp/pqms-keys.json --algs lean,slh --chain 11155111 --nonce 7 --account 0x4242424242424242424242424242424242424242 --sighash "$SIGHASH" > /tmp/pqms-sigs.json

./target/release/pqms aggregate --keys /tmp/pqms-keys.json --algs lean,ml --chain 11155111 --nonce 7 --account 0x4242424242424242424242424242424242424242 --sighash "$SIGHASH" --out /tmp/pqms-agg.hex
./target/release/pqms verify-aggregate --keys /tmp/pqms-keys.json --chain 11155111 --nonce 7 --account 0x4242424242424242424242424242424242424242 --sighash "$SIGHASH" --proof /tmp/pqms-agg.hex

# Foundry model, real verifiers
./target/release/pqms dump-vector --out docs/lean-vector.json
python3 scripts/add-junctions.py docs/lean-vector.json
cd contracts && forge test

# leanVM proof of the leanSPHINCS component
./scripts/prove-stark.sh

# Halmos policy checks
cd contracts/halmos && halmos --contract PolicyHalmosTest

# SDK, Foundry, and Halmos
./scripts/test.sh
```

The key file holds secret seeds. Keep it off shared disks.

## What proofs and tests do not cover

- The leanVM proof covers one leanSPHINCS signature. It does not cover the
  mixed 2-of-3 statement.
- The 30,000 gas EIP-8288 leanSTARK verifier cost is modelled, not measured.
- The frame sighash is a research encoding. It is not the SSZ
  `compute_sig_hash` of the current EIP-8141 draft.
- The derived address is a CREATE2 address with the draft's factory and salt,
  simplified initcode. That initcode pushes the authenticator and the id and
  returns empty. It is not the draft PR #13025 de-novo address. The draft
  initcode embeds `id` and `auth`, calls `addSigner`, checks
  `authenticateTransaction`, and executes `SETSELFDELEGATE(DEFAULT_ACCOUNT)`.
- The native aggregate path checks the `PQMSAGG1` encoding. It is not a STARK
  verifier.
- Halmos checks the pure 2-of-3 policy, not the Keystore and not the signature
  algorithms.
- The Keystore, authenticator, and VERIFY contracts are research models. They
  are not the canonical EIP-8571 or EIP-8141 deployments.
- KEYSTORE has no canonical address yet. The SDK uses the research placeholder
  `0x0000000000000000000000000000000000008571` only as documentation.
- leanSPHINCS signing in this SDK does not enforce the published signing limit.
- A non-signing (bystander) member can inflate VERIFY gas (measured 1,374,078 vs 941,479). Wallets should cap VERIFY gas or pick the signers themselves.
- `authenticateTransaction` takes the bound message from calldata, so the caller (default account or frame) must bind it to the transaction signature hash.
- This repository has not had a formal audit.
- Nothing here was sent to a public network.

## Sources

- Vitalik Buterin, 30 Dec 2026, mixed-algorithm multisig:
  https://x.com/VitalikButerin/status/2138304069957779495
- Vitalik Buterin, 30 Dec 2026, EIP-8288 leanPCS wrapping:
  https://x.com/VitalikButerin/status/2138306835966754872
- EIP-8141: https://eips.ethereum.org/EIPS/eip-8141
- EIP-8141 draft pull request 13025, pinned at `d41c0de82a5f`:
  https://github.com/ethereum/EIPs/pull/13025
- EIP-8571 Keystore: https://eips.ethereum.org/EIPS/eip-8571
- EIP-7997 factory: https://eips.ethereum.org/EIPS/eip-7997
- EIP-8288: https://eips.ethereum.org/EIPS/eip-8288
- leanPCS: https://github.com/leanEthereum/leanPCS
- leanVM: https://github.com/leanEthereum/leanVM
- leanSPHINCS EVM verifier: https://github.com/ethereum/lean-sphincs
- PQ signature leaves: https://github.com/NethermindEth/lean-bindings/pull/16
- EVM PQ verifiers and published gas: https://github.com/ethereum/evm-pq-verifiers
- FIPS 204 ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205 SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
