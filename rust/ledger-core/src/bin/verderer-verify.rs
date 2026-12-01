//! `verderer-verify` — the independent verifier.
//!
//! ```text
//! verderer-verify log         --dir D    recompute the whole log vs. its signed checkpoint
//! verderer-verify inclusion              (JSON bundle on stdin) verify a record offline
//! verderer-verify tiles       --tiles D  (JSON on stdin) reconstruct the proof from tile files
//! verderer-verify consistency            (JSON on stdin) prove one checkpoint extends another (M13)
//! ```
//!
//! The `inclusion` mode takes no directory and contacts no service: it is the offline,
//! transferable check at the heart of Verderer's value (DESIGN §6.4). stdin JSON:
//!
//! ```text
//! {"record_b64": "...", "index": N, "proof": ["<hex>", ...],
//!  "checkpoint": "<signed note>", "pubkey_hex": "<hex>"}
//! ```
//!
//! The `tiles` mode (M2c) takes the same JSON **without** `proof`: the inclusion proof
//! is reconstructed from fetched C2SP tile files alone, each tile authenticated against
//! the checkpoint's signed root before use.

use std::io::Read;

use base64::Engine;
use ledger_core::{
    unix_to_iso8601, verify_bundle, verify_consistency, verify_inclusion,
    verify_inclusion_from_tiles, verify_ots, Ledger, ERR_OTS_NO_HEADER, ERR_OTS_PENDING,
};
use sha2::{Digest, Sha256};
use tlog_tiles::Hash;

fn opt(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("log") => {
            let Some(dir) = opt(&args, "--dir") else {
                eprintln!("--dir is required");
                return 2;
            };
            let ledger = match Ledger::open(&dir) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            match ledger.verify_log() {
                Ok(msg) => {
                    println!("VALID {msg}");
                    0
                }
                Err(e) => {
                    println!("INVALID {e}");
                    1
                }
            }
        }
        Some("inclusion") => {
            let mut s = String::new();
            if std::io::stdin().read_to_string(&mut s).is_err() {
                eprintln!("failed to read JSON from stdin");
                return 1;
            }
            let value: serde_json::Value = match serde_json::from_str(&s) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let b64 = base64::engine::general_purpose::STANDARD;
            let record = match b64.decode(value["record_b64"].as_str().unwrap_or("")) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let index = value["index"].as_u64().unwrap_or(u64::MAX);
            let proof: Vec<Hash> = value["proof"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .filter_map(|h| hex::decode(h).ok())
                        .filter_map(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                        .map(Hash)
                        .collect()
                })
                .unwrap_or_default();
            let checkpoint = value["checkpoint"].as_str().unwrap_or("");
            let pubkey = value["pubkey_hex"].as_str().unwrap_or("");
            match verify_inclusion(&record, index, &proof, checkpoint, pubkey) {
                Ok(msg) => {
                    println!("VALID {msg}");
                    0
                }
                Err(e) => {
                    println!("INVALID {e}");
                    1
                }
            }
        }
        Some("tiles") => {
            let Some(base) = opt(&args, "--tiles") else {
                eprintln!("--tiles <dir> is required (a directory laid out as tile/<h>/<l>/<n>)");
                return 2;
            };
            let mut s = String::new();
            if std::io::stdin().read_to_string(&mut s).is_err() {
                eprintln!("failed to read JSON from stdin");
                return 1;
            }
            let value: serde_json::Value = match serde_json::from_str(&s) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let b64 = base64::engine::general_purpose::STANDARD;
            let record = match b64.decode(value["record_b64"].as_str().unwrap_or("")) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let index = value["index"].as_u64().unwrap_or(u64::MAX);
            let checkpoint = value["checkpoint"].as_str().unwrap_or("");
            let pubkey = value["pubkey_hex"].as_str().unwrap_or("");
            match verify_inclusion_from_tiles(
                &record,
                index,
                std::path::Path::new(&base),
                checkpoint,
                pubkey,
            ) {
                Ok(msg) => {
                    println!("VALID {msg}");
                    0
                }
                Err(e) => {
                    println!("INVALID {e}");
                    1
                }
            }
        }
        Some("consistency") => {
            // (JSON on stdin) verify that new_checkpoint's tree extends old_checkpoint's (M13):
            //   {"old_checkpoint": "...", "new_checkpoint": "...", "proof": ["<hex>", ...],
            //    "pubkey_hex": "..."}
            let mut s = String::new();
            if std::io::stdin().read_to_string(&mut s).is_err() {
                eprintln!("failed to read JSON from stdin");
                return 1;
            }
            let value: serde_json::Value = match serde_json::from_str(&s) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let proof: Vec<Hash> = value["proof"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .filter_map(|h| hex::decode(h).ok())
                        .filter_map(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                        .map(Hash)
                        .collect()
                })
                .unwrap_or_default();
            match verify_consistency(
                value["old_checkpoint"].as_str().unwrap_or(""),
                value["new_checkpoint"].as_str().unwrap_or(""),
                &proof,
                value["pubkey_hex"].as_str().unwrap_or(""),
            ) {
                Ok(msg) => {
                    println!("CONSISTENT {msg}");
                    0
                }
                Err(e) => {
                    println!("INCONSISTENT {e}");
                    1
                }
            }
        }
        Some("ots") => {
            // (JSON on stdin) verify an OpenTimestamps anchor over a checkpoint offline (M13b):
            //   {"checkpoint": "<signed note>", "proof": "<base64 .ots>",
            //    "headers": {"<height>": "<80-byte header hex>", ...}}
            let mut s = String::new();
            if std::io::stdin().read_to_string(&mut s).is_err() {
                eprintln!("failed to read JSON from stdin");
                return 1;
            }
            let value: serde_json::Value = match serde_json::from_str(&s) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let anchored = Sha256::digest(value["checkpoint"].as_str().unwrap_or("").as_bytes());
            let proof = match base64::engine::general_purpose::STANDARD
                .decode(value["proof"].as_str().unwrap_or(""))
            {
                Ok(b) => b,
                Err(e) => {
                    println!("INVALID ots: bad base64 proof: {e}");
                    return 1;
                }
            };
            let mut headers: std::collections::BTreeMap<u32, [u8; 80]> =
                std::collections::BTreeMap::new();
            if let Some(obj) = value["headers"].as_object() {
                for (height, hex_val) in obj {
                    match (
                        height.parse::<u32>(),
                        hex::decode(hex_val.as_str().unwrap_or("")),
                    ) {
                        (Ok(h), Ok(bytes)) if bytes.len() == 80 => {
                            let mut arr = [0u8; 80];
                            arr.copy_from_slice(&bytes);
                            headers.insert(h, arr);
                        }
                        _ => {
                            println!("INVALID ots: bad header entry for height {height}");
                            return 1;
                        }
                    }
                }
            }
            match verify_ots(anchored.as_slice(), &proof, &headers) {
                Ok(b) => {
                    println!(
                        "VALID ots: existed no later than {} (Bitcoin block {} {})",
                        unix_to_iso8601(b.unix_time),
                        b.height,
                        b.block_hash_hex
                    );
                    0
                }
                // Real proof, but nothing to bound offline (pending, or header not carried).
                Err(e) if e == ERR_OTS_PENDING || e == ERR_OTS_NO_HEADER => {
                    println!("UNVERIFIED {e}");
                    2
                }
                Err(e) => {
                    println!("INVALID {e}");
                    1
                }
            }
        }
        Some("bundle") => {
            // verderer-verify bundle <file.json> [--root <pem>]... [--witness name:hex]... [--quorum K]
            // Verify a downloaded proof bundle offline; pinned TSA roots verify any anchors,
            // pinned witness keys + a quorum require C2SP cosignatures (M8).
            let Some(path) = args.get(1).filter(|a| !a.starts_with("--")) else {
                eprintln!("usage: verderer-verify bundle <file.json> [--root <pem>]... [--witness name:hex]... [--quorum K]");
                return 2;
            };
            // Ship the independent third-party TSA roots we trust by default (M2b-2);
            // --root adds more (e.g. a self-hosted dev TSA).
            let mut roots: Vec<String> = vec![
                include_str!("../../roots/digicert_g4.crt").to_string(),
                include_str!("../../roots/freetsa.crt").to_string(),
            ];
            let mut witnesses: Vec<(String, ledger_core::VerifyingKey)> = Vec::new();
            let mut quorum: usize = 0;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--root" => match args.get(i + 1).map(std::fs::read_to_string) {
                        Some(Ok(pem)) => {
                            roots.push(pem);
                            i += 2;
                        }
                        _ => {
                            eprintln!("--root needs a readable PEM file");
                            return 2;
                        }
                    },
                    "--witness" => {
                        let Some((name, hex)) = args.get(i + 1).and_then(|s| s.split_once(':'))
                        else {
                            eprintln!("--witness needs name:pubkeyhex");
                            return 2;
                        };
                        match ledger_core::vk_from_hex(hex) {
                            Ok(vk) => witnesses.push((name.to_string(), vk)),
                            Err(e) => {
                                eprintln!("bad witness key: {e}");
                                return 2;
                            }
                        }
                        i += 2;
                    }
                    "--quorum" => {
                        let Some(k) = args.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                            eprintln!("--quorum needs an integer");
                            return 2;
                        };
                        quorum = k;
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let json = match std::fs::read_to_string(path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            match verify_bundle(&json, &roots, &witnesses, quorum) {
                Ok(msg) => {
                    println!("VALID {msg}");
                    0
                }
                Err(e) => {
                    println!("INVALID {e}");
                    1
                }
            }
        }
        Some("--version") | Some("version") => {
            println!("verderer-verify {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => {
            eprintln!(
                "usage: verderer-verify log --dir D | verderer-verify inclusion (JSON on stdin) | verderer-verify tiles --tiles D (JSON on stdin) | verderer-verify consistency (JSON on stdin) | verderer-verify bundle <file.json>"
            );
            2
        }
    }
}
