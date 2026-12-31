//! Research SDK for a 2-of-3 post-quantum default account.
//!
//! Algorithms: leanSPHINCS, SLH-DSA-SHA2-128s, ML-DSA-44.
//! This crate verifies signatures natively. It does not produce a leanPCS STARK.

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{
    KeyGen as _, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier,
};
use lean_sphincs::{
    verify as lean_verify, LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE,
    SIG_SIZE,
};
use serde::{Deserialize, Serialize};

pub const FACTORY: [u8; 20] = hex20("4e59b44847b379578588920cA78FbF26c0B4956C");
pub const DEFAULT_ACCOUNT: [u8; 20] = hex20("0000000000000000000000000000000000008141");
pub const RESEARCH_KEYSTORE: [u8; 20] = hex20("0000000000000000000000000000000000008571");
pub const SALT: [u8; 32] = [0u8; 32];
pub const THRESHOLD: u8 = 2;

pub const ALG_LEANSPHINCS: u8 = 0;
pub const ALG_SLH_DSA_SHA2_128S: u8 = 1;
pub const ALG_ML_DSA_44: u8 = 2;

pub const LEANSTARK_VERIFICATION_GAS_MODEL: u64 = 30_000;
pub const LEANSPHINCS_VERIFICATION_GAS_MODEL: u64 = 3_000;

const DOMAIN_COMMIT: &[u8] = b"pqms.commitment.v1";
const DOMAIN_BOUND: &[u8] = b"pqms.bound.v1";
const DOMAIN_SIGHASH: &[u8] = b"pqms.frame-sighash.v1";
const AGG_MAGIC: &[u8; 8] = b"PQMSAGG1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyFile {
    pub lean_seed: String,
    pub slh_sk_seed: String,
    pub slh_sk_prf: String,
    pub slh_pk_seed: String,
    pub ml_seed: String,
    pub lean_pk: String,
    pub slh_pk: String,
    pub ml_pk: String,
}

#[derive(Clone)]
pub struct KeySet {
    pub lean_seed: [u8; 32],
    pub slh_sk_seed: [u8; 16],
    pub slh_sk_prf: [u8; 16],
    pub slh_pk_seed: [u8; 16],
    pub ml_seed: [u8; 32],
    pub lean_pk: [u8; PUB_KEY_SIZE],
    pub slh_pk: Vec<u8>,
    pub ml_pk: Vec<u8>,
    pub ml_sk: ml_dsa_44::PrivateKey,
    pub slh_sk: slh_dsa_sha2_128s::PrivateKey,
}

#[derive(Debug, Clone)]
pub struct FrameTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub sender: [u8; 20],
    pub max_fee: u128,
    pub call_data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MemberSig {
    pub alg: u8,
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AggregateProof {
    pub chain_id: u64,
    pub account: [u8; 20],
    pub nonce: u64,
    pub sighash: [u8; 32],
    pub commitment: [u8; 32],
    pub members: Vec<MemberSig>,
}

#[derive(Debug)]
pub enum Error {
    Msg(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Msg(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for Error {}

fn err(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

const fn hex20(s: &str) -> [u8; 20] {
    let b = s.as_bytes();
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = (hex_nibble(b[i * 2]) << 4) | hex_nibble(b[i * 2 + 1]);
        i += 1;
    }
    out
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

pub fn keccak(data: &[u8]) -> [u8; 32] {
    keccak256::hash(data)
}

fn u256_u64(v: u64) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[24..].copy_from_slice(&v.to_be_bytes());
    o
}

fn u256_u128(v: u128) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[16..].copy_from_slice(&v.to_be_bytes());
    o
}

fn u256_u8(v: u8) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[31] = v;
    o
}

fn addr_word(a: &[u8; 20]) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[12..].copy_from_slice(a);
    o
}

fn pad32(data: &[u8]) -> Vec<u8> {
    let mut o = data.to_vec();
    let rem = o.len() % 32;
    if rem != 0 {
        o.resize(o.len() + (32 - rem), 0);
    }
    o
}

/// ABI encode of `(bytes32,uint8,bytes,uint8,bytes,uint8,bytes)` after the domain word is separate.
pub fn commitment(lean_pk: &[u8], slh_pk: &[u8], ml_pk: &[u8]) -> [u8; 32] {
    let domain = keccak(DOMAIN_COMMIT);
    // head: domain, threshold, alg0, off0, alg1, off1, alg2, off2 = 8 words
    let head_words = 8usize;
    let mut tail = Vec::new();
    let mut offsets = [0u32; 3];
    let pks: [&[u8]; 3] = [lean_pk, slh_pk, ml_pk];
    for (i, pk) in pks.iter().enumerate() {
        offsets[i] = (head_words * 32 + tail.len()) as u32;
        let mut len = [0u8; 32];
        len[28..].copy_from_slice(&(pk.len() as u32).to_be_bytes());
        tail.extend_from_slice(&len);
        tail.extend_from_slice(&pad32(pk));
    }
    let mut enc = Vec::new();
    enc.extend_from_slice(&domain);
    enc.extend_from_slice(&u256_u8(THRESHOLD));
    enc.extend_from_slice(&u256_u8(ALG_LEANSPHINCS));
    enc.extend_from_slice(&u256_u64(offsets[0] as u64));
    enc.extend_from_slice(&u256_u8(ALG_SLH_DSA_SHA2_128S));
    enc.extend_from_slice(&u256_u64(offsets[1] as u64));
    enc.extend_from_slice(&u256_u8(ALG_ML_DSA_44));
    enc.extend_from_slice(&u256_u64(offsets[2] as u64));
    enc.extend_from_slice(&tail);
    keccak(&enc)
}

pub fn member_id(alg: u8, pk: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + pk.len());
    buf.push(alg);
    buf.extend_from_slice(pk);
    keccak(&buf)
}

pub fn sighash(tx: &FrameTx) -> [u8; 32] {
    let domain = keccak(DOMAIN_SIGHASH);
    let data_hash = keccak(&tx.call_data);
    let mut enc = Vec::new();
    enc.extend_from_slice(&domain);
    enc.extend_from_slice(&u256_u64(tx.chain_id));
    enc.extend_from_slice(&u256_u64(tx.nonce));
    enc.extend_from_slice(&addr_word(&tx.sender));
    enc.extend_from_slice(&u256_u128(tx.max_fee));
    enc.extend_from_slice(&data_hash);
    keccak(&enc)
}

pub fn bound_message(
    chain_id: u64,
    account: &[u8; 20],
    nonce: u64,
    sighash: &[u8; 32],
) -> [u8; 32] {
    let domain = keccak(DOMAIN_BOUND);
    let mut enc = Vec::new();
    enc.extend_from_slice(&domain);
    enc.extend_from_slice(&u256_u64(chain_id));
    enc.extend_from_slice(&addr_word(account));
    enc.extend_from_slice(&u256_u64(nonce));
    enc.extend_from_slice(sighash);
    keccak(&enc)
}

pub fn lean_message(bound: &[u8; 32]) -> [u8; MESSAGE_LEN] {
    let mut m = [0u8; MESSAGE_LEN];
    m[..32].copy_from_slice(bound);
    m
}

/// Simplified initcode. This is not the draft PR #13025 de-novo initcode.
/// CREATE2 uses the draft factory and salt 0 with this simplified initcode.
pub fn initcode(authenticator: &[u8; 20], id: &[u8; 32]) -> Vec<u8> {
    let mut code = Vec::with_capacity(1 + 20 + 1 + 1 + 32 + 1 + 6);
    code.push(0x73); // PUSH20
    code.extend_from_slice(authenticator);
    code.push(0x50); // POP
    code.push(0x7f); // PUSH32
    code.extend_from_slice(id);
    code.push(0x50); // POP
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xf3]); // RETURN empty
    code
}

pub fn create2_address(authenticator: &[u8; 20], id: &[u8; 32]) -> [u8; 20] {
    let code = initcode(authenticator, id);
    let code_hash = keccak(&code);
    let mut buf = Vec::with_capacity(1 + 20 + 32 + 32);
    buf.push(0xff);
    buf.extend_from_slice(&FACTORY);
    buf.extend_from_slice(&SALT);
    buf.extend_from_slice(&code_hash);
    let h = keccak(&buf);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&h[12..]);
    addr
}

fn rand32() -> Result<[u8; 32], Error> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| err(e.to_string()))?;
    Ok(b)
}

fn rand16() -> Result<[u8; 16], Error> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| err(e.to_string()))?;
    Ok(b)
}

pub fn keygen() -> Result<KeySet, Error> {
    keygen_from_seeds(rand32()?, rand16()?, rand16()?, rand16()?, rand32()?)
}

pub fn keygen_from_seeds(
    lean_seed: [u8; 32],
    slh_sk_seed: [u8; 16],
    slh_sk_prf: [u8; 16],
    slh_pk_seed: [u8; 16],
    ml_seed: [u8; 32],
) -> Result<KeySet, Error> {
    let lean_pk = lean_sphincs::key_gen(&lean_seed).to_bytes();
    let (slh_pk_obj, slh_sk) =
        slh_dsa_sha2_128s::KG::keygen_from_seed(&slh_sk_seed, &slh_sk_prf, &slh_pk_seed);
    let slh_pk = SlhSerDes::into_bytes(slh_pk_obj).to_vec();
    let (ml_pk_obj, ml_sk) = ml_dsa_44::KG::keygen_from_seed(&ml_seed);
    let ml_pk = ml_pk_obj.into_bytes().to_vec();
    Ok(KeySet {
        lean_seed,
        slh_sk_seed,
        slh_sk_prf,
        slh_pk_seed,
        ml_seed,
        lean_pk,
        slh_pk,
        ml_pk,
        ml_sk,
        slh_sk,
    })
}

impl KeySet {
    pub fn to_file(&self) -> KeyFile {
        KeyFile {
            lean_seed: hex::encode(self.lean_seed),
            slh_sk_seed: hex::encode(self.slh_sk_seed),
            slh_sk_prf: hex::encode(self.slh_sk_prf),
            slh_pk_seed: hex::encode(self.slh_pk_seed),
            ml_seed: hex::encode(self.ml_seed),
            lean_pk: hex::encode(self.lean_pk),
            slh_pk: hex::encode(&self.slh_pk),
            ml_pk: hex::encode(&self.ml_pk),
        }
    }

    pub fn from_file(f: &KeyFile) -> Result<Self, Error> {
        let lean_seed = parse32(&f.lean_seed)?;
        let slh_sk_seed = parse16(&f.slh_sk_seed)?;
        let slh_sk_prf = parse16(&f.slh_sk_prf)?;
        let slh_pk_seed = parse16(&f.slh_pk_seed)?;
        let ml_seed = parse32(&f.ml_seed)?;
        let keys = keygen_from_seeds(lean_seed, slh_sk_seed, slh_sk_prf, slh_pk_seed, ml_seed)?;
        if hex::encode(keys.lean_pk) != f.lean_pk
            || hex::encode(&keys.slh_pk) != f.slh_pk
            || hex::encode(&keys.ml_pk) != f.ml_pk
        {
            return Err(err("public keys do not match seeds"));
        }
        Ok(keys)
    }

    pub fn commitment(&self) -> [u8; 32] {
        commitment(&self.lean_pk, &self.slh_pk, &self.ml_pk)
    }

    pub fn pk(&self, alg: u8) -> Result<&[u8], Error> {
        match alg {
            ALG_LEANSPHINCS => Ok(&self.lean_pk),
            ALG_SLH_DSA_SHA2_128S => Ok(&self.slh_pk),
            ALG_ML_DSA_44 => Ok(&self.ml_pk),
            _ => Err(err("unknown algorithm")),
        }
    }

    pub fn sign_alg(&self, alg: u8, bound: &[u8; 32]) -> Result<Vec<u8>, Error> {
        match alg {
            ALG_LEANSPHINCS => {
                let msg = lean_message(bound);
                Ok(lean_sphincs::sign(&self.lean_seed, &msg).to_bytes().to_vec())
            }
            ALG_SLH_DSA_SHA2_128S => SlhSigner::try_sign(&self.slh_sk, bound, &[], false)
                .map(|s| s.to_vec())
                .map_err(|e| err(e)),
            ALG_ML_DSA_44 => self
                .ml_sk
                .try_sign_with_seed(&[0u8; 32], bound, &[])
                .map(|s| s.to_vec())
                .map_err(|e| err(e)),
            _ => Err(err("unknown algorithm")),
        }
    }
}

pub fn verify_alg(alg: u8, pk: &[u8], bound: &[u8; 32], sig: &[u8]) -> bool {
    match alg {
        ALG_LEANSPHINCS => {
            if pk.len() != PUB_KEY_SIZE || sig.len() != SIG_SIZE {
                return false;
            }
            let pk_arr: [u8; PUB_KEY_SIZE] = pk.try_into().unwrap();
            let sig_arr: [u8; SIG_SIZE] = sig.try_into().unwrap();
            let pk = LeanSphincsPublicKey::from_bytes(&pk_arr);
            let sig = LeanSphincsSignature::from_bytes(&sig_arr);
            lean_verify(&pk, &lean_message(bound), &sig)
        }
        ALG_SLH_DSA_SHA2_128S => {
            if pk.len() != slh_dsa_sha2_128s::PK_LEN || sig.len() != slh_dsa_sha2_128s::SIG_LEN {
                return false;
            }
            let pk_arr: [u8; slh_dsa_sha2_128s::PK_LEN] = pk.try_into().unwrap();
            let sig_arr: [u8; slh_dsa_sha2_128s::SIG_LEN] = sig.try_into().unwrap();
            match slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_arr) {
                Ok(pk) => SlhVerifier::verify(&pk, bound, &sig_arr, &[]),
                Err(_) => false,
            }
        }
        ALG_ML_DSA_44 => {
            if pk.len() != ml_dsa_44::PK_LEN || sig.len() != ml_dsa_44::SIG_LEN {
                return false;
            }
            let pk_arr: [u8; ml_dsa_44::PK_LEN] = pk.try_into().unwrap();
            let sig_arr: [u8; ml_dsa_44::SIG_LEN] = sig.try_into().unwrap();
            match ml_dsa_44::PublicKey::try_from_bytes(pk_arr) {
                Ok(pk) => pk.verify(bound, &sig_arr, &[]),
                Err(_) => false,
            }
        }
        _ => false,
    }
}

pub fn expected_pk_len(alg: u8) -> Option<usize> {
    match alg {
        ALG_LEANSPHINCS => Some(PUB_KEY_SIZE),
        ALG_SLH_DSA_SHA2_128S => Some(slh_dsa_sha2_128s::PK_LEN),
        ALG_ML_DSA_44 => Some(ml_dsa_44::PK_LEN),
        _ => None,
    }
}

/// Verify a 2-of-3 authorization. `members` must be the three committed keys in algorithm order.
pub fn verify_threshold(
    keys: &KeySet,
    chain_id: u64,
    account: &[u8; 20],
    nonce: u64,
    sighash: &[u8; 32],
    provided: &[MemberSig],
) -> Result<(), Error> {
    if provided.len() < THRESHOLD as usize {
        return Err(err("need 2 signatures"));
    }
    let bound = bound_message(chain_id, account, nonce, sighash);
    let mut seen_alg = [false; 3];
    let mut seen_id = Vec::new();
    let mut ok = 0u8;
    for m in provided {
        if m.alg > 2 {
            return Err(err("unknown algorithm"));
        }
        if seen_alg[m.alg as usize] {
            return Err(err("same algorithm twice"));
        }
        seen_alg[m.alg as usize] = true;
        let expected = keys.pk(m.alg)?;
        if m.pk != expected {
            return Err(err("public key does not match the committed key"));
        }
        let id = member_id(m.alg, &m.pk);
        if seen_id.iter().any(|x| x == &id) {
            return Err(err("same key twice"));
        }
        seen_id.push(id);
        if !verify_alg(m.alg, &m.pk, &bound, &m.sig) {
            return Err(err("invalid signature"));
        }
        ok += 1;
    }
    if ok < THRESHOLD {
        return Err(err("threshold not met"));
    }
    Ok(())
}

pub fn sign_threshold(
    keys: &KeySet,
    algs: &[u8],
    chain_id: u64,
    account: &[u8; 20],
    nonce: u64,
    sighash: &[u8; 32],
) -> Result<Vec<MemberSig>, Error> {
    let bound = bound_message(chain_id, account, nonce, sighash);
    let mut out = Vec::new();
    for alg in algs {
        let pk = keys.pk(*alg)?.to_vec();
        let sig = keys.sign_alg(*alg, &bound)?;
        out.push(MemberSig {
            alg: *alg,
            pk,
            sig,
        });
    }
    verify_threshold(keys, chain_id, account, nonce, sighash, &out)?;
    Ok(out)
}

pub fn encode_aggregate(proof: &AggregateProof) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(AGG_MAGIC);
    o.push(1); // version
    o.extend_from_slice(&proof.chain_id.to_be_bytes());
    o.extend_from_slice(&proof.account);
    o.extend_from_slice(&proof.nonce.to_be_bytes());
    o.extend_from_slice(&proof.sighash);
    o.extend_from_slice(&proof.commitment);
    o.push(proof.members.len() as u8);
    for m in &proof.members {
        o.push(m.alg);
        o.extend_from_slice(&(m.pk.len() as u16).to_be_bytes());
        o.extend_from_slice(&m.pk);
        o.extend_from_slice(&(m.sig.len() as u16).to_be_bytes());
        o.extend_from_slice(&m.sig);
    }
    o
}

pub fn decode_aggregate(bytes: &[u8]) -> Result<AggregateProof, Error> {
    if bytes.len() < 8 + 1 + 8 + 20 + 8 + 32 + 32 + 1 {
        return Err(err("aggregate too short"));
    }
    if &bytes[..8] != AGG_MAGIC {
        return Err(err("bad aggregate magic"));
    }
    if bytes[8] != 1 {
        return Err(err("bad aggregate version"));
    }
    let mut i = 9;
    let chain_id = u64::from_be_bytes(bytes[i..i + 8].try_into().unwrap());
    i += 8;
    let mut account = [0u8; 20];
    account.copy_from_slice(&bytes[i..i + 20]);
    i += 20;
    let nonce = u64::from_be_bytes(bytes[i..i + 8].try_into().unwrap());
    i += 8;
    let mut sighash = [0u8; 32];
    sighash.copy_from_slice(&bytes[i..i + 32]);
    i += 32;
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&bytes[i..i + 32]);
    i += 32;
    let n = bytes[i] as usize;
    i += 1;
    let mut members = Vec::new();
    for _ in 0..n {
        if i + 1 + 2 > bytes.len() {
            return Err(err("truncated member"));
        }
        let alg = bytes[i];
        i += 1;
        let pk_len = u16::from_be_bytes(bytes[i..i + 2].try_into().unwrap()) as usize;
        i += 2;
        if i + pk_len + 2 > bytes.len() {
            return Err(err("truncated pk"));
        }
        let pk = bytes[i..i + pk_len].to_vec();
        i += pk_len;
        let sig_len = u16::from_be_bytes(bytes[i..i + 2].try_into().unwrap()) as usize;
        i += 2;
        if i + sig_len > bytes.len() {
            return Err(err("truncated sig"));
        }
        let sig = bytes[i..i + sig_len].to_vec();
        i += sig_len;
        members.push(MemberSig { alg, pk, sig });
    }
    if i != bytes.len() {
        return Err(err("trailing aggregate bytes"));
    }
    Ok(AggregateProof {
        chain_id,
        account,
        nonce,
        sighash,
        commitment,
        members,
    })
}

/// Native check of the aggregate statement. This is not a STARK verifier.
pub fn verify_aggregate(
    keys: &KeySet,
    proof: &AggregateProof,
    chain_id: u64,
    account: &[u8; 20],
    nonce: u64,
    sighash: &[u8; 32],
) -> Result<(), Error> {
    if proof.chain_id != chain_id {
        return Err(err("wrong chain"));
    }
    if &proof.account != account {
        return Err(err("wrong account"));
    }
    if proof.nonce != nonce {
        return Err(err("wrong nonce"));
    }
    if &proof.sighash != sighash {
        return Err(err("sighash mismatch"));
    }
    if proof.commitment != keys.commitment() {
        return Err(err("commitment mismatch"));
    }
    if proof.members.len() != 3 {
        return Err(err("aggregate must present all three keys"));
    }
    let mut pks: [Option<&[u8]>; 3] = [None, None, None];
    let mut signed = Vec::new();
    for m in &proof.members {
        if m.alg > 2 || pks[m.alg as usize].is_some() {
            return Err(err("bad aggregate member"));
        }
        pks[m.alg as usize] = Some(&m.pk);
        if !m.sig.is_empty() {
            signed.push(m.clone());
        }
    }
    let lean = pks[0].ok_or_else(|| err("missing lean key"))?;
    let slh = pks[1].ok_or_else(|| err("missing slh key"))?;
    let ml = pks[2].ok_or_else(|| err("missing ml key"))?;
    if commitment(lean, slh, ml) != proof.commitment {
        return Err(err("commitment does not match the presented keys"));
    }
    verify_threshold(keys, chain_id, account, nonce, sighash, &signed)
}

pub fn make_aggregate(
    keys: &KeySet,
    algs: &[u8],
    chain_id: u64,
    account: &[u8; 20],
    nonce: u64,
    sighash: &[u8; 32],
) -> Result<AggregateProof, Error> {
    let signed = sign_threshold(keys, algs, chain_id, account, nonce, sighash)?;
    let mut members = Vec::new();
    for alg in [ALG_LEANSPHINCS, ALG_SLH_DSA_SHA2_128S, ALG_ML_DSA_44] {
        if let Some(found) = signed.iter().find(|m| m.alg == alg) {
            members.push(found.clone());
        } else {
            members.push(MemberSig {
                alg,
                pk: keys.pk(alg)?.to_vec(),
                sig: Vec::new(),
            });
        }
    }
    Ok(AggregateProof {
        chain_id,
        account: *account,
        nonce,
        sighash: *sighash,
        commitment: keys.commitment(),
        members,
    })
}

fn parse32(s: &str) -> Result<[u8; 32], Error> {
    let v = hex::decode(s.trim_start_matches("0x")).map_err(|e| err(e.to_string()))?;
    v.try_into().map_err(|_| err("expected 32 bytes"))
}

fn parse16(s: &str) -> Result<[u8; 16], Error> {
    let v = hex::decode(s.trim_start_matches("0x")).map_err(|e| err(e.to_string()))?;
    v.try_into().map_err(|_| err("expected 16 bytes"))
}

pub fn parse_alg(name: &str) -> Result<u8, Error> {
    match name {
        "lean" | "leansphincs" | "0" => Ok(ALG_LEANSPHINCS),
        "slh" | "slh-dsa" | "slh-dsa-sha2-128s" | "1" => Ok(ALG_SLH_DSA_SHA2_128S),
        "ml" | "ml-dsa" | "ml-dsa-44" | "2" => Ok(ALG_ML_DSA_44),
        _ => Err(err(format!("unknown algorithm {name}"))),
    }
}

pub fn alg_name(alg: u8) -> &'static str {
    match alg {
        ALG_LEANSPHINCS => "leanSPHINCS",
        ALG_SLH_DSA_SHA2_128S => "SLH-DSA-SHA2-128s",
        ALG_ML_DSA_44 => "ML-DSA-44",
        _ => "unknown",
    }
}
