use pq_multisig_default_account::*;

fn fixture() -> KeySet {
    keygen_from_seeds([0x11; 32], [0x21; 16], [0x22; 16], [0x23; 16], [0x31; 32]).unwrap()
}

fn sample_tx(account: [u8; 20], nonce: u64) -> (FrameTx, [u8; 32]) {
    let tx = FrameTx {
        chain_id: 11155111,
        nonce,
        sender: account,
        max_fee: 1,
        call_data: b"pqms".to_vec(),
    };
    let sh = sighash(&tx);
    (tx, sh)
}

#[test]
fn keygen_sign_verify_each_algorithm() {
    let keys = fixture();
    let account = [0x42u8; 20];
    let (_tx, sh) = sample_tx(account, 7);
    let bound = bound_message(11155111, &account, 7, &sh);
    for alg in [ALG_LEANSPHINCS, ALG_SLH_DSA_SHA2_128S, ALG_ML_DSA_44] {
        let sig = keys.sign_alg(alg, &bound).unwrap();
        assert!(verify_alg(alg, keys.pk(alg).unwrap(), &bound, &sig));
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!verify_alg(alg, keys.pk(alg).unwrap(), &bound, &bad));
    }
}

#[test]
fn two_of_three_pairs_verify() {
    let keys = fixture();
    let account = [0x42u8; 20];
    let (_tx, sh) = sample_tx(account, 7);
    for algs in [
        [ALG_LEANSPHINCS, ALG_SLH_DSA_SHA2_128S],
        [ALG_LEANSPHINCS, ALG_ML_DSA_44],
        [ALG_SLH_DSA_SHA2_128S, ALG_ML_DSA_44],
    ] {
        let sigs = sign_threshold(&keys, &algs, 11155111, &account, 7, &sh).unwrap();
        verify_threshold(&keys, 11155111, &account, 7, &sh, &sigs).unwrap();
    }
}

#[test]
fn rejects_one_of_three_same_alg_wrong_chain_nonce_and_replay() {
    let keys = fixture();
    let account = [0x42u8; 20];
    let (_tx, sh) = sample_tx(account, 7);
    let one = sign_threshold(
        &keys,
        &[ALG_LEANSPHINCS, ALG_ML_DSA_44],
        11155111,
        &account,
        7,
        &sh,
    )
    .unwrap();
    assert!(verify_threshold(&keys, 11155111, &account, 7, &sh, &one[..1]).is_err());

    let mut same_alg = one.clone();
    same_alg[1] = same_alg[0].clone();
    assert!(verify_threshold(&keys, 11155111, &account, 7, &sh, &same_alg).is_err());

    assert!(verify_threshold(&keys, 1, &account, 7, &sh, &one).is_err());
    assert!(verify_threshold(&keys, 11155111, &account, 8, &sh, &one).is_err());

    // Replay: the same signatures do not authorize the next nonce.
    assert!(verify_threshold(&keys, 11155111, &account, 8, &sh, &one).is_err());
}

#[test]
fn aggregate_roundtrip_and_binding() {
    let keys = fixture();
    let account = [0x42u8; 20];
    let (_tx, sh) = sample_tx(account, 7);
    let proof = make_aggregate(
        &keys,
        &[ALG_LEANSPHINCS, ALG_SLH_DSA_SHA2_128S],
        11155111,
        &account,
        7,
        &sh,
    )
    .unwrap();
    let decoded = decode_aggregate(&encode_aggregate(&proof)).unwrap();
    verify_aggregate(&keys, &decoded, 11155111, &account, 7, &sh).unwrap();
    assert!(verify_aggregate(&keys, &decoded, 1, &account, 7, &sh).is_err());
    assert!(verify_aggregate(&keys, &decoded, 11155111, &account, 8, &sh).is_err());
    let other = [0x43u8; 20];
    assert!(verify_aggregate(&keys, &decoded, 11155111, &other, 7, &sh).is_err());
}

#[test]
fn create2_address_commits_to_authenticator_and_id() {
    let keys = fixture();
    let auth = [0xabu8; 20];
    let id = keys.commitment();
    let a1 = create2_address(&auth, &id);
    let a2 = create2_address(&auth, &id);
    assert_eq!(a1, a2);
    let mut id2 = id;
    id2[0] ^= 1;
    assert_ne!(a1, create2_address(&auth, &id2));
    let mut auth2 = auth;
    auth2[0] ^= 1;
    assert_ne!(a1, create2_address(&auth2, &id));
}

#[test]
fn commitment_changes_if_a_key_changes() {
    let keys = fixture();
    let c1 = keys.commitment();
    let mut slh = keys.slh_pk.clone();
    slh[0] ^= 1;
    let c2 = commitment(&keys.lean_pk, &slh, &keys.ml_pk);
    assert_ne!(c1, c2);
}
