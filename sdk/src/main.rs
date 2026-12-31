use pq_multisig_default_account::*;
use std::env;
use std::fs;
use std::process;

fn usage() -> ! {
    eprintln!(
        "pqms keygen --out keys.json
pqms address --keys keys.json --authenticator 0xADDR
pqms sighash --chain ID --nonce N --sender 0xADDR --calldata 0xHEX
pqms sign --keys keys.json --algs lean,slh --chain ID --nonce N --account 0xADDR --sighash 0xHASH
pqms verify --keys keys.json --chain ID --nonce N --account 0xADDR --sighash 0xHASH --sigs sigs.json
pqms aggregate --keys keys.json --algs lean,ml --chain ID --nonce N --account 0xADDR --sighash 0xHASH --out proof.hex
pqms verify-aggregate --keys keys.json --chain ID --nonce N --account 0xADDR --sighash 0xHASH --proof proof.hex
pqms ffi-verify ALG PKHEX MSGHHEX SIGHEX
pqms dump-vector --out vector.json"
    );
    process::exit(2);
}

fn arg(args: &[String], name: &str) -> String {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
        .unwrap_or_else(|| {
            eprintln!("missing {name}");
            usage();
        })
}

/// The key file holds secret seeds. Create it owner-only (0600) on Unix.
fn write_secret(path: &str, data: &[u8]) {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).expect("open key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600)).expect("key file mode");
    }
    f.write_all(data).expect("write key file");
}

fn parse_addr(s: &str) -> [u8; 20] {
    let v = hex::decode(s.trim_start_matches("0x")).expect("address hex");
    v.try_into().expect("address length")
}

fn parse_hash(s: &str) -> [u8; 32] {
    let v = hex::decode(s.trim_start_matches("0x")).expect("hash hex");
    v.try_into().expect("hash length")
}

fn load_keys(path: &str) -> KeySet {
    let text = fs::read_to_string(path).expect("read keys");
    let file: KeyFile = serde_json::from_str(&text).expect("parse keys");
    KeySet::from_file(&file).expect("keys")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }
    match args[1].as_str() {
        "keygen" => {
            let out = arg(&args, "--out");
            let keys = keygen().expect("keygen");
            write_secret(&out, serde_json::to_string_pretty(&keys.to_file()).unwrap().as_bytes());
            println!("wrote {out}");
            println!("lean_pk 0x{}", hex::encode(keys.lean_pk));
            println!("slh_pk 0x{}", hex::encode(&keys.slh_pk));
            println!("ml_pk 0x{}", hex::encode(&keys.ml_pk));
            println!("commitment 0x{}", hex::encode(keys.commitment()));
        }
        "address" => {
            let keys = load_keys(&arg(&args, "--keys"));
            let auth = parse_addr(&arg(&args, "--authenticator"));
            let id = keys.commitment();
            let addr = create2_address(&auth, &id);
            println!("commitment 0x{}", hex::encode(id));
            println!("initcode 0x{}", hex::encode(initcode(&auth, &id)));
            println!("address 0x{}", hex::encode(addr));
        }
        "sighash" => {
            let tx = FrameTx {
                chain_id: arg(&args, "--chain").parse().unwrap(),
                nonce: arg(&args, "--nonce").parse().unwrap(),
                sender: parse_addr(&arg(&args, "--sender")),
                max_fee: 1,
                call_data: hex::decode(arg(&args, "--calldata").trim_start_matches("0x")).unwrap(),
            };
            println!("0x{}", hex::encode(sighash(&tx)));
        }
        "sign" => {
            let keys = load_keys(&arg(&args, "--keys"));
            let algs: Vec<u8> = arg(&args, "--algs")
                .split(',')
                .map(|s| parse_alg(s).unwrap())
                .collect();
            let chain: u64 = arg(&args, "--chain").parse().unwrap();
            let nonce: u64 = arg(&args, "--nonce").parse().unwrap();
            let account = parse_addr(&arg(&args, "--account"));
            let sh = parse_hash(&arg(&args, "--sighash"));
            let sigs = sign_threshold(&keys, &algs, chain, &account, nonce, &sh).expect("sign");
            let json: Vec<serde_json::Value> = sigs
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "alg": m.alg,
                        "name": alg_name(m.alg),
                        "pk": hex::encode(&m.pk),
                        "sig": hex::encode(&m.sig),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&json).unwrap());
        }
        "verify" => {
            let keys = load_keys(&arg(&args, "--keys"));
            let chain: u64 = arg(&args, "--chain").parse().unwrap();
            let nonce: u64 = arg(&args, "--nonce").parse().unwrap();
            let account = parse_addr(&arg(&args, "--account"));
            let sh = parse_hash(&arg(&args, "--sighash"));
            let text = fs::read_to_string(arg(&args, "--sigs")).unwrap();
            let vals: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
            let mut members = Vec::new();
            for v in vals {
                members.push(MemberSig {
                    alg: v["alg"].as_u64().unwrap() as u8,
                    pk: hex::decode(v["pk"].as_str().unwrap()).unwrap(),
                    sig: hex::decode(v["sig"].as_str().unwrap()).unwrap(),
                });
            }
            match verify_threshold(&keys, chain, &account, nonce, &sh, &members) {
                Ok(()) => println!("ok"),
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            }
        }
        "aggregate" => {
            let keys = load_keys(&arg(&args, "--keys"));
            let algs: Vec<u8> = arg(&args, "--algs")
                .split(',')
                .map(|s| parse_alg(s).unwrap())
                .collect();
            let chain: u64 = arg(&args, "--chain").parse().unwrap();
            let nonce: u64 = arg(&args, "--nonce").parse().unwrap();
            let account = parse_addr(&arg(&args, "--account"));
            let sh = parse_hash(&arg(&args, "--sighash"));
            let proof = make_aggregate(&keys, &algs, chain, &account, nonce, &sh).expect("aggregate");
            let out = arg(&args, "--out");
            fs::write(&out, hex::encode(encode_aggregate(&proof))).unwrap();
            println!("wrote {out}");
            println!("NOTE: native aggregate statement, not a leanPCS STARK");
        }
        "verify-aggregate" => {
            let keys = load_keys(&arg(&args, "--keys"));
            let chain: u64 = arg(&args, "--chain").parse().unwrap();
            let nonce: u64 = arg(&args, "--nonce").parse().unwrap();
            let account = parse_addr(&arg(&args, "--account"));
            let sh = parse_hash(&arg(&args, "--sighash"));
            let hexproof = fs::read_to_string(arg(&args, "--proof")).unwrap();
            let bytes = hex::decode(hexproof.trim()).unwrap();
            let proof = decode_aggregate(&bytes).expect("decode");
            match verify_aggregate(&keys, &proof, chain, &account, nonce, &sh) {
                Ok(()) => {
                    println!("ok");
                    println!("NOTE: native aggregate statement, not a leanPCS STARK");
                }
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            }
        }
        "ffi-verify" => {
            if args.len() != 6 {
                usage();
            }
            let alg = parse_alg(&args[2]).unwrap();
            let pk = hex::decode(args[3].trim_start_matches("0x")).unwrap();
            let msg = hex::decode(args[4].trim_start_matches("0x")).unwrap();
            let sig = hex::decode(args[5].trim_start_matches("0x")).unwrap();
            let bound: [u8; 32] = msg.try_into().expect("message must be 32 bytes");
            if verify_alg(alg, &pk, &bound, &sig) {
                println!("0x01");
            } else {
                println!("0x00");
            }
        }
        "dump-vector" => {
            let out = arg(&args, "--out");
            let keys = keygen_from_seeds(
                [0x11; 32],
                [0x21; 16],
                [0x22; 16],
                [0x23; 16],
                [0x31; 32],
            )
            .unwrap();
            let account = [0x42u8; 20];
            let chain = 11155111u64;
            let nonce = 7u64;
            let tx = FrameTx {
                chain_id: chain,
                nonce,
                sender: account,
                max_fee: 1,
                call_data: b"pqms".to_vec(),
            };
            let sh = sighash(&tx);
            let bound = bound_message(chain, &account, nonce, &sh);
            let lean_sig = keys.sign_alg(ALG_LEANSPHINCS, &bound).unwrap();
            let slh_sig = keys.sign_alg(ALG_SLH_DSA_SHA2_128S, &bound).unwrap();
            let ml_sig = keys.sign_alg(ALG_ML_DSA_44, &bound).unwrap();
            let v = serde_json::json!({
                "chain_id": chain,
                "nonce": nonce,
                "account": hex::encode(account),
                "sighash": hex::encode(sh),
                "bound": hex::encode(bound),
                "commitment": hex::encode(keys.commitment()),
                "lean_pk": hex::encode(keys.lean_pk),
                "slh_pk": hex::encode(&keys.slh_pk),
                "ml_pk": hex::encode(&keys.ml_pk),
                "lean_sig": hex::encode(lean_sig),
                "slh_sig": hex::encode(slh_sig),
                "ml_sig": hex::encode(ml_sig),
                "lean_message": hex::encode(lean_message(&bound)),
            });
            fs::write(&out, serde_json::to_string_pretty(&v).unwrap()).unwrap();
            println!("wrote {out}");
        }
        _ => usage(),
    }
}
