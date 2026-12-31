//! Prove the leanSPHINCS component of the 2-of-3 statement with leanVM.
//!
//! leanVM can aggregate leanSPHINCS signatures. It cannot express SLH-DSA-SHA2-128s,
//! ML-DSA-44, the key commitment, or the 2-of-3 policy. This binary proves that the
//! committed leanSPHINCS key signed the 40-byte lean message derived from the bound
//! sighash, then checks the proof natively.

use lean_sphincs::{
    verify, LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE, SIG_SIZE,
};
use lean_vm::{aggregate, set_low_memory, setup, OutputClaims, MIN_LOG_INV_RATE};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

fn main() {
    let mut args = env::args().skip(1);
    let vector_path = PathBuf::from(
        args.next()
            .unwrap_or_else(|| "docs/lean-vector.json".to_string()),
    );
    let out_path = PathBuf::from(
        args.next()
            .unwrap_or_else(|| "docs/stark-measure.json".to_string()),
    );

    let text = fs::read_to_string(&vector_path).expect("read vector");
    let vector: serde_json::Value = serde_json::from_str(&text).expect("parse vector");
    let pk_bytes = hex_field(&vector, "lean_pk");
    let msg_bytes = hex_field(&vector, "lean_message");
    let sig_bytes = hex_field(&vector, "lean_sig");
    let bound = hex_field(&vector, "bound");
    assert_eq!(pk_bytes.len(), PUB_KEY_SIZE);
    assert_eq!(msg_bytes.len(), MESSAGE_LEN);
    assert_eq!(sig_bytes.len(), SIG_SIZE);
    assert_eq!(&msg_bytes[..32], bound.as_slice());
    assert_eq!(&msg_bytes[32..], &[0u8; 8]);

    let pk = LeanSphincsPublicKey::from_bytes(pk_bytes.as_slice().try_into().unwrap());
    let message: [u8; MESSAGE_LEN] = msg_bytes.as_slice().try_into().unwrap();
    let signature = LeanSphincsSignature::from_bytes(sig_bytes.as_slice().try_into().unwrap());
    assert!(verify(&pk, &message, &signature), "native leanSPHINCS verify failed");

    let setup_started = Instant::now();
    setup(2);
    set_low_memory(true);
    let setup_ms = setup_started.elapsed().as_secs_f64() * 1000.0;

    let prove_started = Instant::now();
    let (claims, proof) = aggregate(
        &[],
        vec![],
        vec![(pk, message, signature)],
        vec![],
        None,
        OutputClaims::All,
        MIN_LOG_INV_RATE,
    )
    .expect("leanVM aggregate");
    let prove_ms = prove_started.elapsed().as_secs_f64() * 1000.0;

    let proof_bytes = proof.to_bytes();
    let verify_started = Instant::now();
    let ok = proof.verify(&claims);
    let verify_ms = verify_started.elapsed().as_secs_f64() * 1000.0;
    assert!(ok, "leanVM proof did not verify");

    // A proof of a different claim set must fail.
    let mut wrong = claims.clone();
    wrong.lean_sphincs[0].1[0] ^= 1;
    assert!(!proof.verify(&wrong), "proof verified a different message");

    let report = serde_json::json!({
        "statement": "the committed leanSPHINCS key signed the 40-byte lean message derived from the bound sighash",
        "proved": true,
        "full_2_of_3_statement_proved": false,
        "missing": [
            "SLH-DSA-SHA2-128s verification inside the STARK",
            "ML-DSA-44 verification inside the STARK",
            "2-of-3 policy: two distinct algorithms and two distinct keys",
            "membership of both keys in the committed key set",
            "binding of chain id, account, and nonce, except that the leanSPHINCS message is bound || 8 zero bytes"
        ],
        "leanvm_commit": "4747573cd981f0cd73c042486ced6bc698fb5682",
        "log_inv_rate": MIN_LOG_INV_RATE,
        "threads": 2,
        "low_memory": true,
        "setup_ms": setup_ms,
        "prove_ms": prove_ms,
        "proof_bytes": proof_bytes.len(),
        "native_verify_ms": verify_ms,
        "rustflags": "-C target-cpu=native",
        "claims_lean_sphincs": claims.lean_sphincs.len(),
        "bound": hex::encode(&bound),
        "lean_message": hex::encode(message),
    });
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).ok();
    }
    fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap() + "\n").unwrap();
    println!("setup_ms {setup_ms:.3}");
    println!("prove_ms {prove_ms:.3}");
    println!("proof_bytes {}", proof_bytes.len());
    println!("native_verify_ms {verify_ms:.3}");
    println!("wrote {}", out_path.display());
}

fn hex_field(vector: &serde_json::Value, name: &str) -> Vec<u8> {
    let s = vector[name].as_str().unwrap_or_else(|| panic!("missing {name}"));
    hex::decode(s).unwrap_or_else(|_| panic!("bad hex {name}"))
}
